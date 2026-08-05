package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha1"
	"encoding/base64"
	"fmt"
	"hash/crc32"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testChunkSize = 1 << 20 // 1 MiB, same as Steam's steam_chunk_size

func splitChunks(data []byte) [][]byte {
	var out [][]byte
	for len(data) > 0 {
		n := testChunkSize
		if len(data) < n {
			n = len(data)
		}
		out = append(out, data[:n])
		data = data[n:]
	}
	return out
}

// makeDepotManifest builds manifest bytes for a depot whose chunks are the
// given wrapped blobs. When encKey is non-nil the chunks and filenames are
// encrypted, mirroring real encrypted depots. When decodedSHA is true the
// manifest chunk id is the SHA-1 of the decoded (decompressed) data — the
// convention of current Steam manifests (2025+) — instead of the classic
// SHA-1 of the raw bytes stored on the CDN.
func makeDepotManifest(depotID uint32, gid uint64, files map[string][]byte, wrap func([]byte) []byte, encKey []byte, decodedSHA bool) ([]byte, map[string][]byte) {
	var pbFiles []pbFile
	var pbChunks []pbChunk
	served := map[string][]byte{} // sha1hex -> bytes the CDN must serve

	for name, content := range files {
		chunks := splitChunks(content)
		var fChunks []pbChunk
		var offset uint64
		for _, block := range chunks {
			wrapped := wrap(block)
			if encKey != nil {
				wrapped = encryptSymmetric(wrapped, encKey)
			}
			sum := sha1.Sum(wrapped)
			if decodedSHA {
				sum = sha1.Sum(block)
			}
			hex := fmt.Sprintf("%x", sum)
			served[hex] = wrapped
			c := pbChunk{
				sha: sum, crc: crc32.ChecksumIEEE(block), offset: offset,
				cbOriginal: uint32(len(block)), cbCompressed: uint32(len(wrapped)),
			}
			fChunks = append(fChunks, c)
			pbChunks = append(pbChunks, c)
			offset += uint64(len(block))
		}
		pbName := name
		if encKey != nil {
			pbName = base64.StdEncoding.EncodeToString(encryptSymmetric([]byte(name), encKey))
		}
		pbFiles = append(pbFiles, pbFile{name: pbName, size: uint64(len(content)), flags: 0, chunks: fChunks})
	}

	raw := buildManifestBytes(depotID, gid, pbFiles, pbChunks, encKey != nil)
	return raw, served
}

func TestDownloadPipeline(t *testing.T) {
	// --- content ----------------------------------------------------------
	file1 := bytes.Repeat([]byte("base-game-data-"), 9000)     // ~126 KiB
	file2 := bytes.Repeat([]byte("abcdef0123456789-"), 200000) // ~3.4 MiB, multi-chunk
	dlcFile := bytes.Repeat([]byte("dlc-payload-"), 5000)

	// --- manifests ---------------------------------------------------------
	manifest570, served570 := makeDepotManifest(570, 85568392920039469,
		map[string][]byte{"dir1/file1.bin": file1, "file2.bin": file2}, makeVZ, nil, false)

	key := bytes.Repeat([]byte{0x33}, 32)
	manifest571, served571 := makeDepotManifest(571, 999,
		map[string][]byte{"dlc/data.bin": dlcFile}, makeVSZ, key, false)

	served := map[string][]byte{}
	for k, v := range served570 {
		served[k] = v
	}
	for k, v := range served571 {
		served[k] = v
	}

	// --- fake CDN ----------------------------------------------------------
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		if len(parts) != 4 || parts[0] != "depot" || parts[2] != "chunk" {
			http.NotFound(w, r)
			return
		}
		sha := parts[3]
		blob, ok := served[sha]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Length", fmt.Sprint(len(blob)))
		w.Write(blob)
	}))
	defer srv.Close()

	// --- zip archive ---------------------------------------------------------
	lua := `addappid(570)
setManifestid(570, "85568392920039469")
addappid(571, 0, "3333333333333333333333333333333333333333333333333333333333333333")
setManifestid(571, "999")
`
	zipPath := filepath.Join(t.TempDir(), "game.zip")
	zf, err := os.Create(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(zf)
	addZip := func(name string, data []byte) {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		w.Write(data)
	}
	addZip("570/570.lua", []byte(lua))
	addZip("570/570_85568392920039469.manifest", manifest570)
	addZip("570/571_999.manifest", manifest571)
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	zf.Close()

	// --- run ---------------------------------------------------------------
	out := filepath.Join(t.TempDir(), "Downloads")
	opts := options{archive: zipPath, output: out, hosts: []string{srv.URL}, jobs: 8}
	if err := downloadArchive(opts); err != nil {
		t.Fatalf("downloadArchive: %v", err)
	}

	// --- verify -------------------------------------------------------------
	check := func(rel string, want []byte) {
		p := filepath.Join(out, "570", rel)
		got, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("file %s mismatch: got %d bytes, want %d", rel, len(got), len(want))
		}
	}
	check("dir1/file1.bin", file1)
	check("file2.bin", file2)
	check("dlc/data.bin", dlcFile)
}

// TestRunFullPipeline drives the real CLI entry point (run -> parseArgs ->
// downloadArchive) end to end, covering detection output, progress setup,
// and exit code 0 on success.
func TestRunFullPipeline(t *testing.T) {
	content := bytes.Repeat([]byte("cli-run-payload-"), 4000)
	manifest, served := makeDepotManifest(314, 555,
		map[string][]byte{"sub/game.bin": content}, makeVZ, nil, false)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		if len(parts) == 4 && parts[0] == "depot" && parts[2] == "chunk" {
			if blob, ok := served[parts[3]]; ok {
				w.Write(blob)
				return
			}
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	zipPath := filepath.Join(t.TempDir(), "game.zip")
	zf, _ := os.Create(zipPath)
	zw := zip.NewWriter(zf)
	w, _ := zw.Create("314/314.lua")
	w.Write([]byte("addappid(314)\nsetManifestid(314, \"555\")\n"))
	w, _ = zw.Create("314/314_555.manifest")
	w.Write(manifest)
	zw.Close()
	zf.Close()

	out := filepath.Join(t.TempDir(), "Downloads")
	code := run([]string{zipPath, "-o", out, "--cdn-host", srv.URL, "--jobs", "4"})
	if code != exitOK {
		t.Fatalf("run() exit = %d, want 0", code)
	}
	got, err := os.ReadFile(filepath.Join(out, "314", "sub", "game.bin"))
	if err != nil || !bytes.Equal(got, content) {
		t.Fatalf("output file wrong: %v", err)
	}
}

// TestDownloadPipelineDirectoryEntries is a regression test for the bug where
// manifest directory markers (flag 0x40) were mistaken for empty files and
// written as 0-byte files named after directories (e.g. "Engine",
// "Engine\\Binaries") instead of real directories.
func TestDownloadPipelineDirectoryEntries(t *testing.T) {
	content := bytes.Repeat([]byte("dir-entry-payload-"), 1000)

	chunks := splitChunks(content)
	var fChunks []pbChunk
	var offset uint64
	served := map[string][]byte{}
	for _, block := range chunks {
		wrapped := makeVZ(block)
		sum := sha1.Sum(wrapped)
		hex := fmt.Sprintf("%x", sum)
		served[hex] = wrapped
		fChunks = append(fChunks, chunkInfo(offset, block, wrapped))
		offset += uint64(len(block))
	}
	// Real Mahou Arms-style paths: backslash separators (Windows-authored
	// manifests). These must become nested directories on every OS, never a
	// single directory with a literal backslash in its name.
	manifest := buildManifestBytes(777, 888, []pbFile{
		{name: "Engine", size: 0, flags: flagDirectory},
		{name: "Engine\\Binaries", size: 0, flags: flagDirectory},
		{name: "Engine\\Binaries\\run.dll", size: uint64(len(content)), chunks: fChunks},
	}, fChunks, false)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		if len(parts) == 4 && parts[0] == "depot" && parts[2] == "chunk" {
			if blob, ok := served[parts[3]]; ok {
				w.Write(blob)
				return
			}
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	zipPath := filepath.Join(t.TempDir(), "game.zip")
	zf, _ := os.Create(zipPath)
	zw := zip.NewWriter(zf)
	w, _ := zw.Create("777/777.lua")
	w.Write([]byte("addappid(777)\nsetManifestid(777, \"888\")\n"))
	w, _ = zw.Create("777/777_888.manifest")
	w.Write(manifest)
	zw.Close()
	zf.Close()

	out := filepath.Join(t.TempDir(), "Downloads")

	opts := options{archive: zipPath, output: out, hosts: []string{srv.URL}, jobs: 4}
	if err := downloadArchive(opts); err != nil {
		t.Fatalf("downloadArchive: %v", err)
	}

	// Directory markers must be real directories, not files.
	for _, d := range []string{"Engine", "Engine/Binaries"} {
		fi, err := os.Stat(filepath.Join(out, "777", d))
		if err != nil {
			t.Fatalf("stat %s: %v", d, err)
		}
		if !fi.IsDir() {
			t.Errorf("%s should be a directory, got mode %v", d, fi.Mode())
		}
	}
	// The real file inside the directories must be intact.
	got, err := os.ReadFile(filepath.Join(out, "777", "Engine", "Binaries", "run.dll"))
	if err != nil || !bytes.Equal(got, content) {
		t.Fatalf("run.dll mismatch: %v", err)
	}

	// --list must not show directory markers as files.
	listing := captureStdout(t, func() {
		if err := listArchive(options{archive: zipPath, output: out}); err != nil {
			t.Errorf("listArchive: %v", err)
		}
	})
	if strings.Contains(listing, "Engine/Binaries  →") {
		t.Errorf("list output lists directory markers as files:\n%s", listing)
	}
	if !strings.Contains(listing, "1 file(s)") {
		t.Errorf("list output should count only real files:\n%s", listing)
	}
}

// TestSafeRelPathNormalizesSeparators verifies backslash manifest paths are
// normalized to real nested paths on every platform (regression: on Unix
// filepath.ToSlash is a no-op, so backslashes were kept inside one name).
func TestSafeRelPathNormalizesSeparators(t *testing.T) {
	got, err := safeRelPath(`Engine\Binaries\ThirdParty\NVIDIA\run.exe`)
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join("Engine", "Binaries", "ThirdParty", "NVIDIA", "run.exe")
	if got != want {
		t.Errorf("safeRelPath = %q, want %q", got, want)
	}
	// Forward-slash paths keep working, and the result is always host-native.
	got, err = safeRelPath("Game/Content/pak.pak")
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join("Game", "Content", "pak.pak"); got != want {
		t.Errorf("safeRelPath(fwd) = %q, want %q", got, want)
	}
	// Traversal and drive-letter rejections still hold after normalization.
	if _, err := safeRelPath(`..\escape`); err == nil {
		t.Error("expected ..\\escape to be rejected")
	}
	if _, err := safeRelPath(`C:\Windows\win.ini`); err == nil {
		t.Error("expected C:\\Windows to be rejected")
	}
}

// TestDownloadPipelineStaleFileBlocked verifies the CLI never deletes or
// overwrites an existing file to make room for a directory — it fails loudly
// with an actionable message instead.
func TestDownloadPipelineStaleFileBlocked(t *testing.T) {
	content := bytes.Repeat([]byte("blocked-payload-"), 500)

	chunks := splitChunks(content)
	var fChunks []pbChunk
	var offset uint64
	served := map[string][]byte{}
	for _, block := range chunks {
		wrapped := makeVZ(block)
		sum := sha1.Sum(wrapped)
		hex := fmt.Sprintf("%x", sum)
		served[hex] = wrapped
		fChunks = append(fChunks, chunkInfo(offset, block, wrapped))
		offset += uint64(len(block))
	}
	manifest := buildManifestBytes(778, 889, []pbFile{
		{name: "Engine", size: 0, flags: flagDirectory},
		{name: "Engine/run.exe", size: uint64(len(content)), chunks: fChunks},
	}, fChunks, false)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		if len(parts) == 4 && parts[0] == "depot" && parts[2] == "chunk" {
			if blob, ok := served[parts[3]]; ok {
				w.Write(blob)
				return
			}
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	zipPath := filepath.Join(t.TempDir(), "game.zip")
	zf, _ := os.Create(zipPath)
	zw := zip.NewWriter(zf)
	w, _ := zw.Create("778/778.lua")
	w.Write([]byte("addappid(778)\nsetManifestid(778, \"889\")\n"))
	w, _ = zw.Create("778/778_889.manifest")
	w.Write(manifest)
	zw.Close()
	zf.Close()

	out := filepath.Join(t.TempDir(), "Downloads")
	// A pre-existing 0-byte file where the manifest expects a directory.
	stale := filepath.Join(out, "778", "Engine")
	if err := os.MkdirAll(filepath.Dir(stale), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stale, []byte("user data"), 0o644); err != nil {
		t.Fatal(err)
	}

	err := downloadArchive(options{archive: zipPath, output: out, hosts: []string{srv.URL}, jobs: 4})
	if err == nil {
		t.Fatal("expected an error when a file blocks a directory marker")
	}
	if !strings.Contains(err.Error(), "delete it and re-run") {
		t.Errorf("error should point at the blocking file, got: %v", err)
	}
	// The user's file must still exist untouched.
	got, err := os.ReadFile(stale)
	if err != nil || string(got) != "user data" {
		t.Fatalf("blocking file was modified/deleted: %v", err)
	}
}

func TestDownloadPipelineResume(t *testing.T) {
	// A pre-existing complete file must be skipped (and re-run is a no-op).
	file1 := bytes.Repeat([]byte("resume-data-"), 3000)
	manifest, served := makeDepotManifest(900, 1234,
		map[string][]byte{"r/one.bin": file1}, makeVZ, nil, false)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		if len(parts) == 4 && parts[0] == "depot" && parts[2] == "chunk" {
			if blob, ok := served[parts[3]]; ok {
				w.Write(blob)
				return
			}
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	zipPath := filepath.Join(t.TempDir(), "game.zip")
	zf, _ := os.Create(zipPath)
	zw := zip.NewWriter(zf)
	w, _ := zw.Create("900/900.lua")
	w.Write([]byte("addappid(900)\nsetManifestid(900, \"1234\")\n"))
	w, _ = zw.Create("900/900_1234.manifest")
	w.Write(manifest)
	zw.Close()
	zf.Close()

	out := filepath.Join(t.TempDir(), "Downloads")
	opts := options{archive: zipPath, output: out, hosts: []string{srv.URL}, jobs: 4}
	if err := downloadArchive(opts); err != nil {
		t.Fatalf("first run: %v", err)
	}
	if err := downloadArchive(opts); err != nil {
		t.Fatalf("second run (resume): %v", err)
	}
	got, err := os.ReadFile(filepath.Join(out, "900", "r", "one.bin"))
	if err != nil || !bytes.Equal(got, file1) {
		t.Fatalf("resumed file mismatch: %v", err)
	}
}

// TestDownloadPipelineDecodedSHA covers current (2025+) Steam manifests whose
// chunk ids are the SHA-1 of the decoded chunk data rather than the raw CDN
// bytes. The downloader must accept the chunk after decoding even though the
// raw bytes hash differently (this is what broke real downloads).
func TestDownloadPipelineDecodedSHA(t *testing.T) {
	content := bytes.Repeat([]byte("decoded-sha-payload-0123456789"), 60000) // ~1.6 MiB, multi-chunk
	key := bytes.Repeat([]byte{0x5A}, 32)
	manifest, served := makeDepotManifest(2026, 42,
		map[string][]byte{"game/data.bin": content}, makeVSZ, key, true)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		if len(parts) == 4 && parts[0] == "depot" && parts[2] == "chunk" {
			if blob, ok := served[parts[3]]; ok {
				w.Header().Set("Content-Length", fmt.Sprint(len(blob)))
				w.Write(blob)
				return
			}
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	zipPath := filepath.Join(t.TempDir(), "game.zip")
	zf, _ := os.Create(zipPath)
	zw := zip.NewWriter(zf)
	w, _ := zw.Create("2026/2026.lua")
	w.Write([]byte("addappid(2026)\naddappid(2026, 0, \"5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a\")\nsetManifestid(2026, \"42\")\n"))
	w, _ = zw.Create("2026/2026_42.manifest")
	w.Write(manifest)
	zw.Close()
	zf.Close()

	out := filepath.Join(t.TempDir(), "Downloads")
	opts := options{archive: zipPath, output: out, hosts: []string{srv.URL}, jobs: 4}
	if err := downloadArchive(opts); err != nil {
		t.Fatalf("downloadArchive: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(out, "2026", "game", "data.bin"))
	if err != nil || !bytes.Equal(got, content) {
		t.Fatalf("output mismatch: %v", err)
	}
}
