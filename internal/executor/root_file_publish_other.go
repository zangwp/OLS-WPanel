//go:build !linux

package executor

import (
	"errors"
	"os"
)

func PublishRootFile(_ *os.Root, _ string, _ bool, _ func(*os.File) error, _ func() error) error {
	return errors.ErrUnsupported
}

func RenameRootedEntry(_ *os.Root, _ string, _ *os.Root, _ string, _ bool) error {
	return errors.ErrUnsupported
}

func EnsureRootDirectory(_ *os.Root, _ string, _ os.FileMode, _ func(*os.File) error) (*os.Root, error) {
	return nil, errors.ErrUnsupported
}

func RemoveMergedDirectory(_ *os.Root, _ string, _ os.FileInfo) error {
	return errors.ErrUnsupported
}
