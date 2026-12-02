//go:build linux

package executor

import (
	"errors"
	"os"
	"syscall"
)

func wordPressReinstallDirectoryIdentity(first, second string) (uint64, uint64, error) {
	a, err := os.Lstat(first)
	if err != nil {
		return 0, 0, err
	}
	b, err := os.Lstat(second)
	if err != nil {
		return 0, 0, err
	}
	one, okOne := a.Sys().(*syscall.Stat_t)
	two, okTwo := b.Sys().(*syscall.Stat_t)
	if !a.IsDir() || !b.IsDir() || !okOne || !okTwo || one.Dev != two.Dev || one.Ino == 0 || two.Ino == 0 || one.Ino == two.Ino {
		return 0, 0, errors.New("网站目录不能在同一文件系统上安全交换")
	}
	return one.Ino, two.Ino, nil
}
