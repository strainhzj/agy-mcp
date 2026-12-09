package manager

import (
	"fmt"

	"github.com/tphakala/agy-mcp/v2/internal/jobstore"
	"github.com/tphakala/agy-mcp/v2/internal/policy"
	"github.com/tphakala/agy-mcp/v2/internal/wslock"
)

// admitWorkspace runs the workspace admission for one write-capable request
// (design section 4.4-2): under the admission mutex, sweep crash residue from
// the holder registry, then probe the workspace lock non-blocking. A busy
// probe refuses the request before any job exists - the binding acquisition
// happens in the supervisor, whose contention failure writes the
// wslock_busy marker and the ExitWsLockBusy sentinel onto the real job dir
// (see supervisor.run).
//
// The sweep's rules (design section 4.4-2): a live supervisor keeps its row
// (its right is guaranteed by the kernel lock it still holds); a dead
// supervisor whose worker never passed the barrier (armed) or never existed
// (none) leaves a removable row; a dead supervisor whose row says the worker
// was running needs a kernel verdict on whether that worker still lives -
// a previous boot's rows sweep outright (the kernel killed everything at
// reboot), same-boot rows are decided by the delegated-cgroup population
// check in canSweepDeadRunningHolder, and an unverifiable row refuses the
// admission (fail-closed).
func (m *Manager) admitWorkspace(access string) error {
	release, err := wslock.AdmissionMutex(m.cfg.StateDir)
	if err != nil {
		return fmt.Errorf("workspace admission: %w", err)
	}
	defer release()

	holders, err := wslock.LoadHolders(m.cfg.StateDir)
	if err != nil {
		return fmt.Errorf("workspace admission: %w", err)
	}
	for _, h := range holders {
		if m.processAlive(jobstore.Meta{
			PID:            h.SupervisorPID,
			StartTimeTicks: h.SupervisorTicks,
			BootID:         h.BootID,
		}) {
			continue
		}
		switch h.WorkerState {
		case wslock.WorkerArmed, wslock.WorkerNone:
			// Nothing can hold the workspace: the supervisor is gone and the
			// worker never reached (or never entered) the barrier. The kernel
			// dropped the dead supervisor's flock, so the row is the only
			// residue.
			if err := wslock.RemoveHolder(m.cfg.StateDir, h.JobID); err != nil {
				return fmt.Errorf("workspace admission: %w", err)
			}
		default:
			// A dead supervisor whose row says the worker was running: the
			// sweep needs a kernel verdict on whether that worker still lives
			// before it may drop the row. canSweepDeadRunningHolder answers
			// from the boot id and the delegated-cgroup population and
			// removes the emptied group; anything unverifiable refuses.
			ok, reason := m.canSweepDeadRunningHolder(h)
			if !ok {
				return fmt.Errorf("workspace holder %s records a running worker whose supervisor is gone; admission refused (%s)", h.JobID, reason)
			}
			if err := wslock.RemoveHolder(m.cfg.StateDir, h.JobID); err != nil {
				return fmt.Errorf("workspace admission: %w", err)
			}
		}
	}

	// The flood gate's space half (design section 4.4-6): the served tree's
	// filesystem must hold the configured free bytes. The threshold itself is
	// required at startup for any ceiling above read-only, so reaching here
	// with a zero threshold is a wiring error and refuses.
	if m.cfg.Policy.WorkspaceMinFreeBytes == 0 {
		return fmt.Errorf("workspace admission: AGY_MCP_WORKSPACE_MIN_FREE is unset; write admission refuses until a threshold is configured")
	}
	if err := policy.AdmissionDiskCheck(m.cfg.Policy.SnapshotRoot, uint64(m.cfg.Policy.WorkspaceMinFreeBytes)); err != nil {
		return err
	}

	mode := wslock.ModeShared
	if access == string(policy.AccessWorkspaceWrite) || access == string(policy.AccessOps) {
		mode = wslock.ModeExclusive
	}
	unlock, err := wslock.TryLock(m.cfg.StateDir, mode)
	if err != nil {
		return fmt.Errorf("workspace is busy: %w", err)
	}
	unlock()
	return nil
}
