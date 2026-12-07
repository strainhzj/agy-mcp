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
