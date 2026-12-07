//go:build !linux && !darwin

package opsd

import (
	"fmt"
	"os"
	"path/filepath"
)

type ledgerLock struct{ file *os.File }

func lockLedger(dir string) (*ledgerLock, error) {
	f, err := os.OpenFile(filepath.Join(dir, "opsd.lock"), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("operations ledger is not supported on this platform: %w", err)
	}
	return &ledgerLock{file: f}, nil
}

func (l *ledgerLock) Close() error {
	err := l.file.Close()
	_ = os.Remove(filepath.Join(filepath.Dir(l.file.Name()), "opsd.lock"))
	return err
}
