//go:build !linux

package handlers

import "os"

const regularFileReadFlags = os.O_RDONLY

func sameFileChangeTime(_, _ os.FileInfo) bool { return true }
