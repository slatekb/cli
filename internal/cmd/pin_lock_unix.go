//go:build unix

package cmd

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

func withMerklePinLock(pinPath string, fn func() error) error {
	if err := os.MkdirAll(filepath.Dir(pinPath), 0o700); err != nil {
		return err
	}
	lockFile, err := os.OpenFile(pinPath+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lockFile.Close()
	for {
		err = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_EX)
		if !errors.Is(err, syscall.EINTR) {
			break
		}
	}
	if err != nil {
		return err
	}
	defer func() {
		_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
	}()
	return fn()
}
