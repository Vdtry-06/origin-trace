//go:build !linux && !darwin

package perf

import "os"

// peakRSS is not measured on this platform (Windows included): -1.
func peakRSS(*os.ProcessState) int64 { return -1 }
