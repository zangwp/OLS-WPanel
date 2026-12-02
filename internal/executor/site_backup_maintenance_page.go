package executor

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

const siteMaintenanceRootPrefix = ".ols-wpanel-site-maintenance-"

func createSiteBackupMaintenancePage(parent, marker string) (string, error) {
	dir, err := os.MkdirTemp(parent, siteMaintenanceRootPrefix)
	if err != nil {
		return "", err
	}
	// This directory was just allocated in a protected parent and has not
	// appeared in any configuration or restore journal yet.
	page := filepath.Join(dir, "maintenance.html")
	if err = os.WriteFile(page, []byte("Website backup maintenance. "+marker), 0644); err == nil {
		err = os.Chmod(dir, 0755)
	}
	if err != nil {
		removeErr := os.Remove(page)
		if errors.Is(removeErr, os.ErrNotExist) {
			removeErr = nil
		}
		return "", errors.Join(err, removeErr, os.Remove(dir))
	}
	return dir, nil
}

// The caller has verified the site binding, directory ownership and live
// vhost. Remove only the original marker file and its otherwise empty parent.
func removeSiteBackupMaintenancePage(dir, marker string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	if len(entries) == 0 {
		// A prior cleanup may have removed the page and stopped before rmdir.
		return os.Remove(dir)
	}
	if len(entries) != 1 || entries[0].Name() != "maintenance.html" {
		return fmt.Errorf("维护页目录内容已变化: %s", dir)
	}
	want := "Website backup maintenance. " + marker
	info, err := entries[0].Info()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() != int64(len(want)) {
		return errors.New("维护标记文件已变化")
	}
	page := filepath.Join(dir, entries[0].Name())
	data, err := os.ReadFile(page)
	if err != nil {
		return err
	}
	if string(data) != want {
		return errors.New("维护标记不属于当前操作")
	}
	if err := os.Remove(page); err != nil {
		return err
	}
	return os.Remove(dir)
}
