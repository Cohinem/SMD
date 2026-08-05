package main

import (
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
)

// progress renders a single-line status (percent, speed, ETA, downloaded
// size, current depot) to stderr, refreshed a few times per second.
type progress struct {
	mu          sync.Mutex
	started     time.Time
	lastTick    time.Time
	lastBytes   int64
	smoothedBps float64
	active      bool
}

func newProgress() *progress {
	now := time.Now()
	return &progress{started: now, lastTick: now}
}

func (p *progress) tick(totalBytes, downloaded int64, depotID uint32, filesDone, filesTotal, chunksDone, chunksTotal int64) {
	now := time.Now()
	elapsed := now.Sub(p.started).Seconds()
	if elapsed <= 0 {
		elapsed = 0.001
	}

	// Exponential moving average of download speed.
	dt := now.Sub(p.lastTick).Seconds()
	if dt > 0 {
		instant := float64(downloaded-p.lastBytes) / dt
		if p.smoothedBps == 0 {
			p.smoothedBps = instant
		} else {
			p.smoothedBps = 0.7*p.smoothedBps + 0.3*instant
		}
	}
	p.lastTick = now
	p.lastBytes = downloaded

	remaining := totalBytes - downloaded
	var eta string
	if p.smoothedBps > 0 && remaining > 0 {
		eta = formatDuration(time.Duration(float64(remaining)/p.smoothedBps) * time.Second)
	} else {
		eta = "--"
	}

	pct := 0.0
	if totalBytes > 0 {
		pct = float64(downloaded) / float64(totalBytes) * 100
	}

	p.mu.Lock()
	active := p.active
	p.mu.Unlock()
	if !active {
		return
	}

	line := fmt.Sprintf(
		"\r[%6.2f%%] %s / %s  ·  %s/s  ·  ETA %s  ·  depot %d  (%d/%d files, %d/%d chunks)",
		pct,
		formatBytes(downloaded),
		formatBytes(totalBytes),
		formatBytes(int64(p.smoothedBps)),
		eta,
		depotID,
		filesDone, filesTotal,
		chunksDone, chunksTotal,
	)
	// Keep the line from smearing on narrow terminals.
	if len(line) > 100 {
		line = line[:100]
	}
	fmt.Fprint(os.Stderr, line)
}

func (p *progress) enable() {
	p.mu.Lock()
	p.active = true
	p.mu.Unlock()
}

func (p *progress) finish() {
	p.mu.Lock()
	active := p.active
	p.active = false
	p.mu.Unlock()
	if active {
		fmt.Fprintln(os.Stderr)
	}
}

func (p *progress) run(totalBytes int64, get func() (down int64, depotID uint32, filesDone, filesTotal, chunksDone, chunksTotal int64), stop <-chan struct{}) {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			down, depotID, fd, ft, cd, ct := get()
			p.tick(totalBytes, down, depotID, fd, ft, cd, ct)
		}
	}
}

// formatBytes renders byte counts with binary units.
func formatBytes(b int64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(b)/float64(div), "KMGTPE"[exp])
}

func formatDuration(d time.Duration) string {
	if d < time.Minute {
		return fmt.Sprintf("%ds", int(d.Seconds()))
	}
	if d < time.Hour {
		return fmt.Sprintf("%dm%02ds", int(d.Minutes()), int(d.Seconds())%60)
	}
	return fmt.Sprintf("%dh%02dm", int(d.Hours()), int(d.Minutes())%60)
}

// isTerminal reports whether f is a character device (a TTY).
func isTerminal(f *os.File) bool {
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

// trimTerminalProgress clears a partial progress line before printing logs.
func trimTerminalProgress() {
	if isTerminal(os.Stderr) {
		fmt.Fprint(os.Stderr, "\r"+strings.Repeat(" ", 100)+"\r")
	}
}
