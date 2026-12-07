//go:build linux || darwin

package opsd

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

type ledgerLock struct{ file *os.File }

func lockLedger(dir string) (*ledgerLock, error) {
	f, err := os.OpenFile(filepath.Join(dir, "opsd.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("operations ledger already has a writer: %w", err)
	}
	return &ledgerLock{file: f}, nil
}

func (l *ledgerLock) Close() error {
	_ = syscall.Flock(int(l.file.Fd()), syscall.LOCK_UN)
	return l.file.Close()
}
