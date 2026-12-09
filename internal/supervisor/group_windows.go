//go:build windows

package supervisor

import "syscall"

type groupHandle interface {
	Terminate(sig syscall.Signal) error
	Close() error
}

// The raw spawn path is refused on Windows (clone3 is Linux-only), so the
// raw handle never exists here.
type rawGroupHandle struct{ pgid int }

func (g rawGroupHandle) Terminate(sig syscall.Signal) error { return syscall.EWINDOWS }

func (g rawGroupHandle) Close() error { return nil }

// reapRefusedWorker mirrors the POSIX reaper; the refused path never runs on
// Windows (the raw spawn is refused there), so there is nothing to wait for.
func reapRefusedWorker(jobID string, pid int) {}
