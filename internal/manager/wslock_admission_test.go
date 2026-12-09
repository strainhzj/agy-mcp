//go:build linux || darwin

package manager

import (
	"os/exec"
	"strings"
	"testing"

	"github.com/tphakala/agy-mcp/v2/internal/policy"
	"github.com/tphakala/agy-mcp/v2/internal/wslock"
)

// writableManager builds a protected manager whose ceiling allows writes, so
// admitWorkspace runs its machinery.
func writableManager(t *testing.T) *Manager {
	t.Helper()
	fp := "sha256:" + strings.Repeat("a", 64)
	pol := policy.Policy{
		Profile:               policy.ProfilePi,
		AccessCeiling:         policy.AccessWorkspaceWrite,
		SnapshotFingerprint:   fp,
		SnapshotRoot:          t.TempDir(),
		WorkspaceMinFreeBytes: 1, // any positive threshold; the gate only needs a configured value here
	}
	return newManager(t, managerOpts{pol: pol, projectID: "proj-1", instanceID: "inst-1", snapshotFingerprint: fp})
}

// writeDeadHolder stages a registry row for a supervisor that is not alive:
// pid 0 fails the liveness check outright, so no real process is needed.
func writeDeadHolder(t *testing.T, state, jobID string, state_wslock wslock.WorkerState) {
	t.Helper()
	if err := wslock.WriteHolder(state, wslock.Holder{
		JobID: jobID, Mode: wslock.ModeExclusive,
		SupervisorPID: 0, WorkerState: state_wslock,
		BootID: readBootID(),
	}); err != nil {
		t.Fatalf("write dead holder: %v", err)
	}
}

// TestAdmitWorkspaceSweepsDeadArmedHolder pins the crash-residue rule
// (design section 4.4-2): a dead supervisor whose worker never passed the
// barrier (armed) leaves a removable row - the sweep removes it and the
// admission succeeds. Removing the armed branch in admitWorkspace turns this
// red.
func TestAdmitWorkspaceSweepsDeadArmedHolder(t *testing.T) {
	m := writableManager(t)
	writeDeadHolder(t, m.cfg.StateDir, "job-dead-armed", wslock.WorkerArmed)
	if err := m.admitWorkspace("workspace-write"); err != nil {
		t.Fatalf("admission with dead armed holder = %v, want success", err)
	}
	rows, err := wslock.LoadHolders(m.cfg.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 0 {
		t.Fatalf("dead armed holder survived the sweep: %+v", rows)
	}
}

// TestAdmitWorkspaceRefusesDeadRunningHolder pins the fail-closed half: a
// dead supervisor whose row says the worker was running needs a kernel
// verdict on whether that worker still lives; a same-boot row that carries
// no cgroup path cannot be verified, so the admission refuses and the row
// stays.
func TestAdmitWorkspaceRefusesDeadRunningHolder(t *testing.T) {
	m := writableManager(t)
	writeDeadHolder(t, m.cfg.StateDir, "job-dead-running", wslock.WorkerRunning)
	err := m.admitWorkspace("workspace-write")
	if err == nil || !strings.Contains(err.Error(), "running worker") {
		t.Fatalf("dead running holder = %v, want a refusal", err)
	}
	rows, err := wslock.LoadHolders(m.cfg.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].JobID != "job-dead-running" {
		t.Fatalf("refused holder was swept anyway: %+v", rows)
	}
}

// pinBootID pins the boot id the sweep compares against, without touching
// /proc.
func pinBootID(t *testing.T, id string) {
	t.Helper()
	orig := readBootID
	readBootID = func() string { return id }
	t.Cleanup(func() { readBootID = orig })
}

// TestAdmitWorkspaceSweepsDeadRunningHolderAcrossReboot pins the recovery
// rule (design section 4.4-2): every process from a previous boot was
// killed by the kernel at reboot, so a dead supervisor's running row from
// that boot sweeps outright - even with no cgroup path to check. Without
// this the whole instance would stay wedged until a human deleted the row
// (the SIGKILL/OOM/power-cycle case).
func TestAdmitWorkspaceSweepsDeadRunningHolderAcrossReboot(t *testing.T) {
	m := writableManager(t)
	pinBootID(t, "current-boot")
	if err := wslock.WriteHolder(m.cfg.StateDir, wslock.Holder{
		JobID: "job-old-boot", Mode: wslock.ModeExclusive,
		SupervisorPID: 0, WorkerState: wslock.WorkerRunning,
		BootID: "previous-boot",
	}); err != nil {
		t.Fatal(err)
	}
	if err := m.admitWorkspace("workspace-write"); err != nil {
		t.Fatalf("admission after reboot = %v, want success", err)
	}
	rows, err := wslock.LoadHolders(m.cfg.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 0 {
		t.Fatalf("previous-boot holder survived the sweep: %+v", rows)
	}
}

// TestAdmitWorkspaceKeepsLiveHolder pins the liveness half: a live
// supervisor's row survives the sweep (its right is guaranteed by the kernel
// lock it still holds), and the admission still succeeds - the probe lock is
// the manager's own and is released before the spawn.
func TestAdmitWorkspaceKeepsLiveHolder(t *testing.T) {
	m := writableManager(t)
	// A real live process: a sleep the test kills at the end. Its recorded
	// identity (pid, ticks, boot) is what the sweep must verify as alive.
	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatalf("spawn live process: %v", err)
	}
	defer func() { _ = cmd.Process.Kill(); _, _ = cmd.Process.Wait() }()
	ticks, ok := m.readStartTimeTicks(cmd.Process.Pid)
	if !ok {
		t.Fatalf("read live process ticks")
	}
	if err := wslock.WriteHolder(m.cfg.StateDir, wslock.Holder{
		JobID: "job-live", Mode: wslock.ModeExclusive,
		SupervisorPID: cmd.Process.Pid, SupervisorTicks: ticks,
		BootID: readBootID(), WorkerState: wslock.WorkerRunning,
	}); err != nil {
		t.Fatal(err)
	}
	if err := m.admitWorkspace("workspace-write"); err != nil {
		t.Fatalf("admission with live holder = %v, want success", err)
	}
	rows, err := wslock.LoadHolders(m.cfg.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].JobID != "job-live" {
		t.Fatalf("live holder was swept: %+v", rows)
	}
}

// TestAdmitWorkspaceBusyRefuses pins the probe: a held workspace lock
// refuses the admission before any job exists, and releasing the lock makes
// the admission succeed.
func TestAdmitWorkspaceBusyRefuses(t *testing.T) {
	m := writableManager(t)
	unlock, err := wslock.TryLock(m.cfg.StateDir, wslock.ModeExclusive)
	if err != nil {
		t.Fatalf("test pre-hold: %v", err)
	}
	if err := m.admitWorkspace("workspace-write"); err == nil || !strings.Contains(err.Error(), "busy") {
		t.Fatalf("held-lock admission = %v, want a busy refusal", err)
	}
	unlock()
	if err := m.admitWorkspace("workspace-write"); err != nil {
		t.Fatalf("admission after release: %v", err)
	}
}
