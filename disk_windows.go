//go:build windows

package main

// freeDiskBytes is unavailable without extra platform code on Windows; disk
// exhaustion is still caught at write time via isDiskFull.
func freeDiskBytes(dir string) (int64, bool) {
	return 0, false
}
