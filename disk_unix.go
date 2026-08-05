//go:build unix

package main

import "syscall"

// freeDiskBytes returns the free bytes on the filesystem containing dir.
func freeDiskBytes(dir string) (int64, bool) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, false
	}
	// bavail can exceed int64 on exotic filesystems; clamp defensively.
	free := uint64(st.Bavail) * uint64(st.Bsize)
	if free > uint64(^uint64(0)>>1) {
		return int64(^uint64(0) >> 1), true
	}
	return int64(free), true
}
