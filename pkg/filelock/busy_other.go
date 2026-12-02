//go:build !windows

package filelock

// isBusy: only Windows has a transient "busy" error for O_EXCL creation.
func isBusy(error) bool { return false }
