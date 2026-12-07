//go:build linux || darwin

package supervisor

import "syscall"

// groupHandle is the process-tree kill seam both spawn paths share: the exec
// path wraps proc.Track's group, the raw spawn path wraps the clone3 child's
// own group (setsid made pid == pgid).
type groupHandle interface {
	Terminate(sig syscall.Signal) error
	Close() error
}

// rawGroupHandle kills the worker's process group by -pgid. Close is a no-op:
// the raw path reaps through proc.WaitPid, which is the only reaper for the
// child.
type rawGroupHandle struct{ pgid int }

func (g rawGroupHandle) Terminate(sig syscall.Signal) error {
	return syscall.Kill(-g.pgid, sig)
}

func (g rawGroupHandle) Close() error { return nil }
