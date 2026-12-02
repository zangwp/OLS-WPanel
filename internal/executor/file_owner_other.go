//go:build !linux

package executor

import (
	"fmt"
	"os"
)

const sitePermissionOpenFlags = 0

func sitePermissionHasMultipleLinks(os.FileInfo) bool {
	return false
}

func fileOwnerIDs(os.FileInfo) (int, int, error) {
	return 0, 0, fmt.Errorf("file lock ownership verification requires Linux")
}
