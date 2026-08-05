package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
)

// depotJob is everything needed to download one depot.
type depotJob struct {
	DepotID  uint32
	Manifest *Manifest
	Key      []byte // 32-byte AES key, nil when the depot has none
}

// writeTarget is where one unique chunk's data must land. remaining counts
// the chunks still to be written for that file; when it reaches zero the file
// is reported complete.
type writeTarget struct {
	path      string
	offset    int64
	remaining *int32
}

// chunkJob is one unique chunk to download.
type chunkJob struct {
	depotID  uint32
	shaHex   string
	origSize uint32
	compSize uint32
	key      []byte // depot AES key (nil when the depot has none)
	targets  []writeTarget
}

// openFilesCache caps the number of simultaneously open output files (games
// can contain tens of thousands of files, far beyond typical fd limits).
const openFilesCacheLimit = 128

// downloader coordinates the worker pool, progress and cancellation.
type downloader struct {
	cdn     *cdnClient
	jobs    []*chunkJob
	workers int

	ctx    context.Context
	cancel context.CancelFunc

	// progress
	totalBytes  atomic.Int64
	downBytes   atomic.Int64
	chunksTotal atomic.Int64
	chunksDone  atomic.Int64
	filesTotal  atomic.Int64
	filesDone   atomic.Int64
	depotID     atomic.Int64 // current depot for display

	mu       sync.Mutex
	open     map[string]*os.File
	lastUsed map[string]int64 // monotonic clock for LRU eviction
	clock    int64
}

func (d *downloader) init() {
	d.open = make(map[string]*os.File)
	d.lastUsed = make(map[string]int64)
}

func newDownloader(cdn *cdnClient, workers int) *downloader {
	if workers <= 0 {
		workers = defaultWorkerCount()
	}
	ctx, cancel := context.WithCancel(context.Background())
	d := &downloader{
		cdn:     cdn,
		workers: workers,
		ctx:     ctx,
		cancel:  cancel,
	}
	d.init()
	return d
}

func defaultWorkerCount() int {
	n := runtime.GOMAXPROCS(0) * 4
	if n < 8 {
		n = 8
	}
	if n > 32 {
		n = 32
	}
	return n
}

// planFiles converts manifest mappings into write targets and chunk jobs.
// Files that already exist with the correct size are skipped (resume).
func (d *downloader) planFiles(depot *depotJob, depotDir string) error {
	seenChunks := map[string]bool{}

	for _, f := range depot.Manifest.Files {
		rel, err := safeRelPath(f.Filename)
		if err != nil {
			return fmt.Errorf("invalid file path %q in manifest: %w", f.Filename, err)
		}
		abs := filepath.Join(depotDir, rel)

		if f.Flags&flagDirectory != 0 {
			// Explicit directory marker: make it a real directory (also
			// covers any parents not listed in the manifest). Never delete
			// or overwrite existing files — if something is in the way,
			// fail loudly so the user can fix it.
			if fi, err := os.Lstat(abs); err == nil && !fi.IsDir() {
				return fmt.Errorf("cannot create directory %s: a file already exists at that path (delete it and re-run)", rel)
			}
			if err := os.MkdirAll(abs, 0o755); err != nil {
				return fmt.Errorf("create directory %s: %w", rel, err)
			}
			continue
		}

		if f.Flags&flagSymlink != 0 {
			if err := d.createSymlink(abs, f.LinkTarget); err != nil {
				return err
			}
			continue
		}

		if f.Size == 0 {
			// Zero-byte file: just touch it.
			if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
				return fmt.Errorf("create dir for %s: %w", rel, err)
			}
			if err := os.WriteFile(abs, nil, 0o644); err != nil {
				return fmt.Errorf("create %s: %w", rel, err)
			}
			continue
		}

		// Resume: if the file already has the full size, skip its chunks.
		if fi, statErr := os.Stat(abs); statErr == nil && fi.Size() == int64(f.Size) {
			d.filesDone.Add(1)
			continue
		}

		d.filesTotal.Add(1)
		if len(f.Chunks) == 0 {
			d.filesDone.Add(1)
			continue
		}
		for _, c := range f.Chunks {
			hex := fmt.Sprintf("%x", c.SHA)
			if seenChunks[hex] {
				continue
			}
			seenChunks[hex] = true
			d.jobs = append(d.jobs, &chunkJob{
				depotID:  depot.DepotID,
				shaHex:   hex,
				origSize: c.OriginalSize,
				compSize: c.CompressedSize,
				key:      depot.Key,
			})
			d.chunksTotal.Add(1)
			d.totalBytes.Add(int64(c.OriginalSize))
		}
	}

	// Assign write targets after jobs are created so shared chunks are
	// downloaded exactly once but written to every referencing file.
	targetIndex := map[string]*chunkJob{}
	for _, j := range d.jobs {
		targetIndex[j.shaHex] = j
	}
	for _, f := range depot.Manifest.Files {
		if f.Flags&flagDirectory != 0 || f.Flags&flagSymlink != 0 || f.Size == 0 {
			continue
		}
		rel, err := safeRelPath(f.Filename)
		if err != nil {
			return err
		}
		abs := filepath.Join(depotDir, rel)
		if fi, statErr := os.Stat(abs); statErr == nil && fi.Size() == int64(f.Size) {
			continue
		}
		remaining := new(int32)
		*remaining = int32(len(f.Chunks))
		for _, c := range f.Chunks {
			hex := fmt.Sprintf("%x", c.SHA)
			if j, ok := targetIndex[hex]; ok {
				j.targets = append(j.targets, writeTarget{path: abs, offset: int64(c.Offset), remaining: remaining})
			}
		}
	}
	return nil
}

// openFile returns a writable handle for abs, evicting the least recently
// used handle when the cache is full so huge games never exhaust fd limits.
func (d *downloader) openFile(abs string) (*os.File, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if f, ok := d.open[abs]; ok {
		d.clock++
		d.lastUsed[abs] = d.clock
		return f, nil
	}
	if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
		return nil, fmt.Errorf("create directory for %s: %w", abs, err)
	}
	if len(d.open) >= openFilesCacheLimit {
		d.evictOldestLocked()
	}
	f, err := os.OpenFile(abs, os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return nil, fmt.Errorf("open %s for writing: %w", abs, err)
	}
	d.clock++
	d.open[abs] = f
	d.lastUsed[abs] = d.clock
	return f, nil
}

func (d *downloader) evictOldestLocked() {
	var oldest string
	var oldestTime int64
	for p, t := range d.lastUsed {
		if oldest == "" || t < oldestTime {
			oldest, oldestTime = p, t
		}
	}
	if oldest == "" {
		return
	}
	if f := d.open[oldest]; f != nil {
		f.Close()
	}
	delete(d.open, oldest)
	delete(d.lastUsed, oldest)
}

func (d *downloader) createSymlink(abs, target string) error {
	if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
		return fmt.Errorf("create dir for symlink %s: %w", abs, err)
	}
	_ = os.Remove(abs)
	if err := os.Symlink(target, abs); err != nil {
		// Windows or restricted filesystems: fall back to a plain file.
		return os.WriteFile(abs, []byte(target), 0o644)
	}
	return nil
}

func (d *downloader) closeFiles() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	var errs []error
	for _, f := range d.open {
		if e := f.Sync(); e != nil {
			errs = append(errs, e)
		}
		if e := f.Close(); e != nil {
			errs = append(errs, e)
		}
	}
	d.open = map[string]*os.File{}
	if len(errs) > 0 {
		return fmt.Errorf("failed to finalize files: %w", errors.Join(errs...))
	}
	return nil
}

// run downloads all planned chunks with a bounded worker pool.
func (d *downloader) run(onProgress func()) error {
	defer d.closeFiles()

	jobs := make(chan *chunkJob)
	var wg sync.WaitGroup
	var firstErr atomic.Value

	for i := 0; i < d.workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for job := range jobs {
				if d.ctx.Err() != nil {
					return
				}
				if err := d.process(job); err != nil {
					firstErr.CompareAndSwap(nil, err)
					d.cancel()
					return
				}
				d.chunksDone.Add(1)
				if onProgress != nil {
					onProgress()
				}
			}
		}()
	}

	for _, job := range d.jobs {
		select {
		case jobs <- job:
		case <-d.ctx.Done():
			close(jobs)
			wg.Wait()
			return d.failure(firstErr)
		}
	}
	close(jobs)
	wg.Wait()
	return d.failure(firstErr)
}

func (d *downloader) failure(firstErr atomic.Value) error {
	if err, ok := firstErr.Load().(error); ok && err != nil {
		return err
	}
	return nil
}

// process downloads, decodes and writes one unique chunk to all its targets.
func (d *downloader) process(job *chunkJob) error {
	d.depotID.Store(int64(job.depotID))
	raw, err := d.cdn.fetchChunk(d.ctx, job.depotID, job.shaHex, job.compSize)
	if err != nil {
		return fmt.Errorf("depot %d chunk %s: %w", job.depotID, job.shaHex, err)
	}
	data, err := decodeChunk(raw, job.key, job.origSize)
	if err != nil {
		return fmt.Errorf("depot %d chunk %s: %w", job.depotID, job.shaHex, err)
	}
	// Chunk identity: current Steam manifests identify a chunk by the SHA-1 of
	// its decoded (decrypted + decompressed) data, while classic manifests use
	// the SHA-1 of the raw bytes as stored on the CDN. Accept either.
	if got := sha1Hex(data); got != job.shaHex && sha1Hex(raw) != job.shaHex {
		return fmt.Errorf("depot %d chunk %s: checksum mismatch (raw %s, decoded %s)",
			job.depotID, job.shaHex, sha1Hex(raw)[:12], got[:12])
	}
	for _, t := range job.targets {
		fh, err := d.openFile(t.path)
		if err != nil {
			return err
		}
		if _, err := fh.WriteAt(data, t.offset); err != nil {
			if isDiskFull(err) {
				return fmt.Errorf("disk full while writing chunk %s: %w", job.shaHex, err)
			}
			return fmt.Errorf("write chunk %s: %w", job.shaHex, err)
		}
		if atomic.AddInt32(t.remaining, -1) == 0 {
			d.filesDone.Add(1)
		}
	}
	d.downBytes.Add(int64(job.origSize))
	return nil
}

func isDiskFull(err error) bool {
	return errors.Is(err, io.ErrShortWrite) ||
		strings.Contains(strings.ToLower(err.Error()), "no space left on device") ||
		strings.Contains(strings.ToLower(err.Error()), "disk full")
}

// safeRelPath validates and normalizes a manifest-relative path so archives
// can never escape the output directory.
//
// Steam manifests use both / and \ as separators (many are authored on
// Windows with backslashes). filepath.ToSlash is a no-op on Unix, so
// backslashes must be replaced explicitly or "Engine\\Binaries" would be
// created as ONE directory whose name contains a backslash instead of a
// nested path.
func safeRelPath(name string) (string, error) {
	name = strings.ReplaceAll(name, "\\", "/")
	name = strings.TrimPrefix(name, "/")
	if filepath.IsAbs(name) {
		return "", errors.New("path traversal detected: absolute path")
	}
	parts := strings.Split(name, "/")
	for i, p := range parts {
		switch p {
		case "", ".", "..":
			return "", errors.New("path traversal detected")
		}
		if i == 0 && strings.Contains(p, ":") {
			return "", errors.New("drive-letter path not allowed")
		}
	}
	return filepath.FromSlash(name), nil
}
