//go:build !windows

package transport

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

func tryTrustLock(file *os.File) (bool, error) {
	err := unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB)
	if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
		return false, nil
	}
	return err == nil, err
}

func protectTrustFile(path string) error { return os.Chmod(path, 0600) }
