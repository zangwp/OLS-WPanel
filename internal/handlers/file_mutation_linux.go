//go:build linux

package handlers

import (
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

const regularFileReadFlags = os.O_RDONLY | unix.O_NONBLOCK

func sameFileChangeTime(before, after os.FileInfo) bool {
	a, ok := before.Sys().(*syscall.Stat_t)
	b, other := after.Sys().(*syscall.Stat_t)
	return ok && other && a.Ctim == b.Ctim
}
