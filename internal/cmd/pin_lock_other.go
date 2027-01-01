//go:build !unix

package cmd

import (
	"os"
	"path/filepath"
	"sync"
)

var merklePinMu sync.Mutex

func withMerklePinLock(pinPath string, fn func() error) error {
	if err := os.MkdirAll(filepath.Dir(pinPath), 0o700); err != nil {
		return err
	}
	merklePinMu.Lock()
	defer merklePinMu.Unlock()
	return fn()
}
