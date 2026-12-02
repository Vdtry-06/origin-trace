package filelock

import (
	"errors"
	"syscall"
)

// isBusy reports an error Windows returns while another process's lock file
// is being deleted (a pending delete): creating it again is refused with
// ERROR_ACCESS_DENIED until the delete completes, so it is retried like an
// existing lock.
func isBusy(err error) bool { return errors.Is(err, syscall.ERROR_ACCESS_DENIED) }
