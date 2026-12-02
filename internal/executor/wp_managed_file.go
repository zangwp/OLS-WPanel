package executor

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/zangwp/OLS-WPanel/internal/config"
)

var lintManagedPHPFile = func(content string) error {
	cmd := exec.Command(LSPHPBinaryPath(), "-l")
	cmd.Stdin = strings.NewReader(content)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("PHP 语法检查失败: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

func managedWordPressPath(webRoot string, parts ...string) (string, error) {
	webRoot = filepath.Clean(strings.TrimSpace(webRoot))
	if webRoot == "" || webRoot == "." || webRoot == string(filepath.Separator) || !filepath.IsAbs(webRoot) {
		return "", fmt.Errorf("网站目录不安全")
	}
	if cfg := config.AppConfig; cfg != nil && strings.TrimSpace(cfg.Paths.WWWRoot) != "" {
		if _, err := managedSubpath(cfg.Paths.WWWRoot, webRoot, "网站目录"); err != nil {
			return "", err
		}
	}
	rootInfo, err := os.Lstat(webRoot)
	if err != nil {
		return "", err
	}
	if !rootInfo.IsDir() || rootInfo.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("网站目录不是普通目录")
	}
	target := filepath.Join(append([]string{webRoot}, parts...)...)
	rel, err := filepath.Rel(webRoot, target)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("目标路径不在网站目录内")
	}
	current := webRoot
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		current = filepath.Join(current, part)
		info, statErr := os.Lstat(current)
		if os.IsNotExist(statErr) {
			continue
		}
		if statErr != nil {
			return "", statErr
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("目标路径包含符号链接: %s", current)
		}
	}
	return target, nil
}

func writeManagedPHPFile(webRoot, path string, data []byte, fallbackMode os.FileMode) error {
	return publishManagedPHP(webRoot, path, data, fallbackMode, nil)
}

func publishManagedPHP(webRoot, path string, data []byte, mode os.FileMode, owner func(*os.File) error) error {
	rel, err := filepath.Rel(webRoot, path)
	if err != nil || !filepath.IsLocal(rel) || rel == "." {
		return fmt.Errorf("invalid managed PHP path")
	}
	if _, err := managedWordPressPath(webRoot, rel); err != nil {
		return err
	}
	root, err := openSitePermissionRoot(webRoot)
	if err != nil {
		return err
	}
	defer root.Close()
	parent, err := root.OpenRoot(filepath.Dir(rel))
	if err != nil {
		return err
	}
	defer parent.Close()
	name := filepath.Base(rel)
	before, err := parent.Lstat(name)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if before != nil {
		if !before.Mode().IsRegular() {
			return fmt.Errorf("managed PHP target is not a regular file")
		}
		if owner == nil {
			uid, gid, err := fileOwnerIDs(before)
			if err != nil {
				return err
			}
			owner = func(f *os.File) error { return f.Chown(uid, gid) }
			mode = before.Mode().Perm()
		}
	}
	check := func() error {
		if _, err := managedWordPressPath(webRoot, rel); err != nil {
			return err
		}
		dir, err := parent.Stat(".")
		current, statErr := os.Lstat(filepath.Dir(path))
		if err != nil || statErr != nil || !os.SameFile(dir, current) {
			return fmt.Errorf("managed PHP directory changed")
		}
		now, err := parent.Lstat(name)
		if before == nil && os.IsNotExist(err) {
			return nil
		}
		if err != nil || before == nil || !os.SameFile(before, now) || before.Size() != now.Size() || !before.ModTime().Equal(now.ModTime()) {
			return fmt.Errorf("managed PHP target changed")
		}
		return nil
	}
	return PublishRootFile(parent, name, before != nil, func(file *os.File) error {
		if err := lintManagedPHPFile(string(data)); err != nil {
			return err
		}
		if _, err := file.Write(data); err != nil {
			return err
		}
		if owner != nil {
			if err := owner(file); err != nil {
				return err
			}
		}
		return file.Chmod(mode)
	}, check)
}

// ensureManagedMUDirectory preserves ownership of existing directories and plugins.
func ensureManagedMUDirectory(webRoot, systemUser string) (func(*os.File) error, error) {
	if _, err := managedWordPressPath(webRoot, "wp-content", "mu-plugins"); err != nil {
		return nil, err
	}
	root, err := openSitePermissionRoot(webRoot)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	var owner func(*os.File) error
	if strings.TrimSpace(systemUser) != "" {
		owner, err = SiteFileOwnership(systemUser)
		if err != nil {
			return nil, err
		}
	}
	content, err := EnsureRootDirectory(root, "wp-content", 0755, owner)
	if err != nil {
		return nil, err
	}
	defer content.Close()
	mu, err := EnsureRootDirectory(content, "mu-plugins", 0755, owner)
	if err != nil {
		return nil, err
	}
	defer mu.Close()
	return owner, nil
}

func removeManagedPHPFile(webRoot, path string) error {
	rel, err := filepath.Rel(webRoot, path)
	if err != nil || !filepath.IsLocal(rel) || rel == "." {
		return fmt.Errorf("invalid managed PHP path")
	}
	if _, err := managedWordPressPath(webRoot, rel); err != nil {
		return err
	}
	root, err := openSitePermissionRoot(webRoot)
	if err != nil {
		return err
	}
	defer root.Close()
	parent, err := root.OpenRoot(filepath.Dir(rel))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	defer parent.Close()
	name := filepath.Base(rel)
	info, err := parent.Lstat(name)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("managed PHP target is not a file")
	}
	return parent.Remove(name)
}

func readManagedSnapshot(base, path string, limit int64) ([]byte, bool, error) {
	name, err := filepath.Rel(base, path)
	if err != nil || !filepath.IsLocal(name) || name == "." {
		return nil, false, fmt.Errorf("invalid snapshot path")
	}
	root, err := openSitePermissionRoot(base)
	if err != nil {
		return nil, false, err
	}
	defer root.Close()
	f, err := openSitePermissionFile(root, name, os.O_RDONLY)
	if os.IsNotExist(err) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	before, err := f.Stat()
	if err != nil || !before.Mode().IsRegular() || before.Size() > limit {
		return nil, false, fmt.Errorf("invalid managed snapshot")
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, false, err
	}
	after, err := f.Stat()
	if err != nil || int64(len(data)) != before.Size() || after.Size() != before.Size() || !after.ModTime().Equal(before.ModTime()) {
		return nil, false, fmt.Errorf("managed snapshot changed during read")
	}
	return data, true, nil
}
