package database

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/google/uuid"
	"github.com/zangwp/OLS-WPanel/internal/filelock"
)

const backupStageLock = ".ols-wpanel-snapshot.lock"
const backupStageHeader = "OLS WPanel SQLite snapshot v1 "

// Publish complete identity data before creating a snapshot. Concurrent first
// writers use the winning inode; a short write cannot publish a partial token.
func publishBackupStageReservation(dir string, writeToken func(*os.File) error) error {
	tmp, err := os.CreateTemp(dir, ".ols-wpanel-reservation-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := writeToken(tmp); err != nil {
		tmp.Close()
		return err
	}
	if err := errors.Join(tmp.Sync(), tmp.Close()); err != nil {
		return err
	}
	if err := os.Link(tmp.Name(), filepath.Join(dir, backupStageLock)); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	return nil
}

func writeBackupStageToken(file *os.File) error {
	id, err := uuid.NewRandom()
	if err != nil {
		return err
	}
	_, err = io.WriteString(file, backupStageHeader+id.String()+"\n")
	return err
}

// A persistent, locked reservation identifies the one unpublished snapshot
// that may be discarded after a crash. Old versions' random files cannot be
// distinguished from active VACUUM targets and are deliberately untouched.
func acquireBackupStage(dir string) (string, *os.File, error) {
	lockPath := filepath.Join(dir, backupStageLock)
	info, err := os.Lstat(lockPath)
	if errors.Is(err, os.ErrNotExist) {
		if err := publishBackupStageReservation(dir, writeBackupStageToken); err != nil {
			return "", nil, err
		}
		info, err = os.Lstat(lockPath)
	}
	if err != nil {
		return "", nil, err
	}
	if !info.Mode().IsRegular() {
		return "", nil, fmt.Errorf("invalid backup reservation: %s", lockPath)
	}
	lock, err := os.OpenFile(lockPath, os.O_RDWR, 0)
	if err != nil {
		return "", nil, err
	}
	ok := false
	defer func() {
		if !ok {
			lock.Close()
		}
	}()
	locked, err := filelock.Exclusive(lock, true)
	if err != nil {
		return "", nil, err
	}
	if !locked {
		return "", nil, errors.New("backup reservation unavailable")
	}
	current, err := os.Lstat(lockPath)
	if err != nil {
		return "", nil, err
	}
	opened, err := lock.Stat()
	if err != nil {
		return "", nil, err
	}
	if !current.Mode().IsRegular() || !os.SameFile(current, opened) {
		return "", nil, errors.New("backup reservation changed")
	}
	token, err := io.ReadAll(io.LimitReader(lock, 128))
	if err != nil {
		return "", nil, err
	}
	id, okHeader := strings.CutPrefix(string(token), backupStageHeader)
	id, okEnd := strings.CutSuffix(id, "\n")
	parsed, err := uuid.Parse(id)
	if !okHeader || !okEnd || err != nil || parsed.String() != id {
		return "", nil, fmt.Errorf("invalid backup reservation: %s", lockPath)
	}
	// The marker must survive whenever its associated working file survives.
	if err := syncBackupDirectory(dir); err != nil {
		return "", nil, err
	}
	staged := filepath.Join(dir, ".ols-wpanel-snapshot-"+id+".db")
	for _, suffix := range []string{"-journal", "-wal", "-shm", ""} {
		name := staged + suffix
		entry, err := os.Lstat(name)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return "", nil, err
		}
		if !entry.Mode().IsRegular() {
			return "", nil, fmt.Errorf("unexpected backup staging file: %s", name)
		}
		if err := os.Remove(name); err != nil {
			return "", nil, err
		}
	}
	ok = true
	return staged, lock, nil
}
