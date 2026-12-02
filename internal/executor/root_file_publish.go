//go:build linux

package executor

import (
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
)

// PublishRootFile writes and syncs a file in a private directory on the same
// filesystem before publishing it through the held parent directory.
func PublishRootFile(parent *os.Root, name string, replace bool, prepare func(*os.File) error, beforePublish func() error) error {
	if !rootedFileName(name) {
		return fmt.Errorf("invalid file name")
	}
	return withPublicationStage(parent, func(stage *os.Root, _ string) error {
		const stagedFile = "file"
		file, err := stage.OpenFile(stagedFile, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return err
		}
		defer stage.Remove(stagedFile)
		defer file.Close()
		if err := prepare(file); err != nil {
			return err
		}
		if err := file.Sync(); err != nil {
			return err
		}
		if err := file.Close(); err != nil {
			return err
		}
		if beforePublish != nil {
			if err := beforePublish(); err != nil {
				return err
			}
		}
		return RenameRootedEntry(stage, stagedFile, parent, name, replace)
	})
}

func withPublicationStage(parent *os.Root, publish func(*os.Root, string) error) error {
	stageName := ".ols-wpanel-stage-" + rand.Text()
	if err := parent.Mkdir(stageName, 0700); err != nil {
		return err
	}
	stage, err := openFilePublicationStage(parent, stageName)
	if err != nil {
		return err
	}
	defer stage.Close()
	stageInfo, err := stage.Stat(".")
	if err != nil {
		return err
	}

	defer func() {
		if current, err := parent.Lstat(stageName); err == nil && os.SameFile(stageInfo, current) {
			_ = parent.Remove(stageName)
		}
	}()
	return publish(stage, stageName)
}

func openRootChildDirectory(parent *os.Root, name string) (*os.Root, error) {
	info, err := parent.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("expected directory: %s", name)
	}
	child, err := parent.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	opened, err := child.Stat(".")
	if err != nil || !os.SameFile(info, opened) {
		child.Close()
		return nil, fmt.Errorf("directory changed while opening: %s", name)
	}
	return child, nil
}

// EnsureRootDirectory assigns ownership only to directories created by this call.
func EnsureRootDirectory(parent *os.Root, name string, mode os.FileMode, owner func(*os.File) error) (*os.Root, error) {
	if !rootedFileName(name) {
		return nil, fmt.Errorf("invalid directory name")
	}
	if child, err := openRootChildDirectory(parent, name); !os.IsNotExist(err) {
		return child, err
	}
	err := withPublicationStage(parent, func(stage *os.Root, _ string) error {
		const childName = "dir"
		if err := stage.Mkdir(childName, 0700); err != nil {
			return err
		}
		defer stage.Remove(childName)
		dir, err := stage.Open(childName)
		if err != nil {
			return err
		}
		defer dir.Close()
		if owner != nil {
			if err := owner(dir); err != nil {
				return err
			}
		}
		if err := dir.Chmod(mode); err != nil {
			return err
		}
		return RenameRootedEntry(stage, childName, parent, name, false)
	})
	if err != nil && !os.IsExist(err) {
		return nil, err
	}
	return openRootChildDirectory(parent, name)
}

// RemoveMergedDirectory only removes the original empty directory. If a site
// writer adds another entry, put the directory back without overwriting it.
func RemoveMergedDirectory(parent *os.Root, name string, expected os.FileInfo) error {
	if !rootedFileName(name) || expected == nil || !expected.IsDir() {
		return fmt.Errorf("invalid merged directory")
	}
	return withPublicationStage(parent, func(stage *os.Root, stageName string) error {
		const claimed = "source"
		if err := RenameRootedEntry(parent, name, stage, claimed, false); err != nil {
			return err
		}
		current, err := stage.Lstat(claimed)
		if err == nil && os.SameFile(expected, current) {
			err = stage.Remove(claimed)
			if err == nil {
				return nil
			}
		} else if err == nil {
			err = fmt.Errorf("source directory was replaced")
		}
		if restoreErr := RenameRootedEntry(stage, claimed, parent, name, false); restoreErr == nil {
			return err
		}
		recovery := ".ols-wpanel-move-recovered-" + rand.Text()
		if restoreErr := RenameRootedEntry(stage, claimed, parent, recovery, false); restoreErr == nil {
			return fmt.Errorf("源目录已变化，已恢复至 %s: %w", filepath.Join(parent.Name(), recovery), err)
		}
		return fmt.Errorf("源目录已保留至 %s: %w", filepath.Join(parent.Name(), stageName, claimed), err)
	})
}

// RenameRootedEntry renames a direct child of a held source directory into a
// direct child of a held destination directory.
func RenameRootedEntry(source *os.Root, sourceName string, dest *os.Root, destName string, replace bool) error {
	if !rootedFileName(sourceName) || !rootedFileName(destName) {
		return fmt.Errorf("invalid file name")
	}
	return renameRootedEntry(source, sourceName, dest, destName, replace)
}

func rootedFileName(name string) bool {
	return filepath.IsLocal(name) && filepath.Base(name) == name && name != "."
}
