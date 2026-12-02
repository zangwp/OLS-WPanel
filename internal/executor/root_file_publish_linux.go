//go:build linux

package executor

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

func openFilePublicationStage(parent *os.Root, name string) (*os.Root, error) {
	dir, err := parent.Open(".")
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	var info unix.Stat_t
	if err := unix.Fstat(fd, &info); err != nil {
		return nil, err
	}
	if int(info.Uid) != os.Geteuid() || info.Mode&0777 != 0700 {
		return nil, fmt.Errorf("invalid file publication staging ownership or permissions")
	}
	return os.OpenRoot(fmt.Sprintf("/proc/self/fd/%d", fd))
}

func renameRootedEntry(source *os.Root, sourceName string, dest *os.Root, destName string, replace bool) error {
	srcDir, err := source.Open(".")
	if err != nil {
		return err
	}
	defer srcDir.Close()
	dstDir := srcDir
	if dest != source {
		dstDir, err = dest.Open(".")
		if err != nil {
			return err
		}
		defer dstDir.Close()
	}
	if replace {
		return unix.Renameat(int(srcDir.Fd()), sourceName, int(dstDir.Fd()), destName)
	}
	return unix.Renameat2(int(srcDir.Fd()), sourceName, int(dstDir.Fd()), destName, unix.RENAME_NOREPLACE)
}
