//go:build !windows

package filelock

import (
	"errors"
	"os"
	"syscall"
)

func Exclusive(file *os.File, wait bool) (bool, error) {
	if file == nil {
		return false, os.ErrInvalid
	}
	flags := syscall.LOCK_EX
	if !wait {
		flags |= syscall.LOCK_NB
	}
	err := syscall.Flock(int(file.Fd()), flags)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
		return false, nil
	}
	return false, err
}

func Unlock(file *os.File) error {
	if file == nil {
		return nil
	}
	return syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
}
