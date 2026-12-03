//go:build linux || darwin

package manager

import (
	"syscall"

	"github.com/tphakala/agy-mcp/v2/internal/jobstore"
	"github.com/tphakala/agy-mcp/v2/internal/proc"
)

// requestCancel forwards SIGTERM to the supervisor, which its signal handler turns
// into a graceful cancel of agy (SIGTERM, then SIGKILL after a grace window).
// proc.Signal treats an already-exited PID (ESRCH) as success.
//
// The sentinel file is written BEFORE the signal and is the discriminating
// record: the supervisor treats an arriving SIGTERM as a manager cancel only
// when this file exists, so a systemd stop (the same signal, no file) is
// classified as an interruption instead of a fabricated cancel (MEASURED
// 2026-12-03: a service restart during a running job reported "cancelled"
// where the hardening plan requires "interrupted"). Writing the file here
// also gives Linux parity with the Windows path below.
func (m *Manager) requestCancel(meta jobstore.Meta) error {
	dir, err := m.store.Dir(meta.ID)
	if err != nil {
		return err
	}
	if err := jobstore.WriteCancelDir(dir); err != nil {
		return err
	}
	return proc.Signal(meta.PID, syscall.SIGTERM)
}
