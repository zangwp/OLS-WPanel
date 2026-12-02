//go:build !linux

package executor

import "errors"

func wordPressReinstallDirectoryIdentity(string, string) (uint64, uint64, error) {
	return 0, 0, errors.New("网站目录原子交换仅支持 Linux")
}
