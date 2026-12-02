package config

import (
	"os"
	"path/filepath"
)

// WriteAccountConfig atomically replaces a panel configuration containing credentials.
func WriteAccountConfig(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".account-config-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = f.Chmod(0600); err != nil {
		f.Close()
		return err
	}
	if _, err = f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err = f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
