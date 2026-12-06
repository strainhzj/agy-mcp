package manager

import (
	"fmt"
)

// Cancel asks the job's supervisor to terminate its agy child. The supervisor
// then terminates agy and writes the exit-code sentinel, so the job ends in a
// definite "cancelled" state. If the supervisor is no longer alive (already
// exited, or a stale PID), Cancel is a no-op success and Status reports the
// terminal state from disk.
//
// How the request reaches the supervisor is platform-specific (requestCancel):
// Linux forwards SIGTERM to the supervisor PID; Windows writes a cancel sentinel
// file the supervisor polls for, since Windows has no POSIX signal to deliver to
// an arbitrary process.
// CancelForCaller binds cancel to the job's creator (design section 1.3-5):
// a scoped caller may only cancel its own jobs, and read_all does not cross
// this line (it grants reads, never lifecycle mutations). The refusal reads
// like a missing job.
func (m *Manager) CancelForCaller(scope CallerScope, id string) error {
	if scope.Caller == "" {
		return m.Cancel(id)
	}
	if err := m.ownershipRefused(id); err != nil {
		return err
	}
	meta, err := m.store.Load(id)
	if err != nil {
		return err
	}
	if meta.Caller != scope.Caller {
		return unknownJobErr(id)
	}
	return m.Cancel(id)
}

func (m *Manager) Cancel(id string) error {
	// Refuse before touching anything: a protected instance never signals a
	// foreign job's supervisor, not even to cancel it, and the refusal reads
	// like a missing job (see ownershipRefused).
	if err := m.ownershipRefused(id); err != nil {
		return err
	}
	meta, err := m.store.Load(id)
	if err != nil {
		return fmt.Errorf("load job %s to cancel: %w", id, err)
	}
	// Confirm the recorded PID is still our supervisor before acting, so a recycled
	// PID is never cancelled. requestCancel tolerates a supervisor that exits
	// between this check and the request.
	if !m.processAlive(meta) {
		return nil
	}
	if err := m.requestCancel(meta); err != nil {
		return fmt.Errorf("request supervisor cancel: %w", err)
	}
	return nil
}
