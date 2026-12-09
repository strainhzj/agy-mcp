//go:build linux

package manager

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tphakala/agy-mcp/v2/internal/wslock"
)

// pinDelegatedJobsRoot pins the delegated subtree root the sweep reasons
// about, without a real delegated cgroup.
func pinDelegatedJobsRoot(t *testing.T, root string) {
	t.Helper()
	orig := delegatedJobsRoot
	delegatedJobsRoot = func() (string, error) { return root, nil }
	t.Cleanup(func() { delegatedJobsRoot = orig })
}

// stageRunningHolder writes a dead supervisor's running row (pid 0 fails
// liveness outright) pinned to the pinned current boot, whose cgroup path is
// cgPath. The stand-in directory gets an empty cgroup.procs when createProcs
// is set, matching the shape the sweep reads.
func stageRunningHolder(t *testing.T, state, jobID, cgPath string, createProcs bool) {
	t.Helper()
	pinBootID(t, "current-boot")
	if createProcs {
		if err := os.MkdirAll(cgPath, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(cgPath, "cgroup.procs"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := wslock.WriteHolder(state, wslock.Holder{
		JobID: jobID, Mode: wslock.ModeExclusive,
		SupervisorPID: 0, WorkerState: wslock.WorkerRunning,
		BootID: "current-boot", CgroupPath: cgPath,
	}); err != nil {
		t.Fatal(err)
	}
}

// TestAdmitWorkspaceSweepsDeadRunningHolderWhenCgroupEmpty pins the same
// boot self-heal: a dead supervisor's running row whose delegated group is
// verifiably empty sweeps, and the emptied group is removed so the next job
// starts from a clean directory. Breaking canSweepDeadRunningHolder's empty
// verdict (or its wiring into admitWorkspace) turns this red.
func TestAdmitWorkspaceSweepsDeadRunningHolderWhenCgroupEmpty(t *testing.T) {
	m := writableManager(t)
	root := t.TempDir()
	jobsRoot := filepath.Join(root, "jobs")
	cg := filepath.Join(jobsRoot, "job-x")
	stageRunningHolder(t, m.cfg.StateDir, "job-x", cg, true)
	pinDelegatedJobsRoot(t, jobsRoot)

	if err := m.admitWorkspace("workspace-write"); err != nil {
		t.Fatalf("admission with an empty dead-worker group = %v, want success", err)
	}
	if _, err := os.Stat(cg); !os.IsNotExist(err) {
		t.Fatalf("emptied group survived the sweep (stat err %v)", err)
	}
	rows, err := wslock.LoadHolders(m.cfg.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 0 {
		t.Fatalf("swept holder survived: %+v", rows)
	}
}

// TestAdmitWorkspaceSweepsDeadRunningHolderWhenCgroupGone pins the missing
// group reading as empty (the group was never created or is already gone).
func TestAdmitWorkspaceSweepsDeadRunningHolderWhenCgroupGone(t *testing.T) {
	m := writableManager(t)
	root := t.TempDir()
	jobsRoot := filepath.Join(root, "jobs")
	cg := filepath.Join(jobsRoot, "job-gone")
	stageRunningHolder(t, m.cfg.StateDir, "job-gone", cg, false)
	pinDelegatedJobsRoot(t, jobsRoot)

	if err := m.admitWorkspace("workspace-write"); err != nil {
		t.Fatalf("admission with a missing dead-worker group = %v, want success", err)
	}
	rows, err := wslock.LoadHolders(m.cfg.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 0 {
		t.Fatalf("swept holder survived: %+v", rows)
	}
}

// TestAdmitWorkspaceRefusesDeadRunningHolderWhenCgroupPopulated pins the
// fail-closed half of the same-boot verdict: processes still inside the
// group (a worker that may still live) refuse the admission and keep the
// row. The check is recursive: a populated child group refuses too.
func TestAdmitWorkspaceRefusesDeadRunningHolderWhenCgroupPopulated(t *testing.T) {
	for _, tc := range []struct {
		name   string
		nested bool
	}{{"group itself populated", false}, {"nested child populated", true}} {
		t.Run(tc.name, func(t *testing.T) {
			m := writableManager(t)
			root := t.TempDir()
			jobsRoot := filepath.Join(root, "jobs")
			cg := filepath.Join(jobsRoot, "job-busy")
			stageRunningHolder(t, m.cfg.StateDir, "job-busy", cg, true)
			pinDelegatedJobsRoot(t, jobsRoot)
			populated := cg
			if tc.nested {
				populated = filepath.Join(cg, "child")
				if err := os.MkdirAll(populated, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(populated, "cgroup.procs"), []byte("999999\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := os.WriteFile(filepath.Join(cg, "cgroup.procs"), []byte("999999\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}

			err := m.admitWorkspace("workspace-write")
			if err == nil || !strings.Contains(err.Error(), "still holds processes") {
				t.Fatalf("populated-group admission = %v, want a refusal", err)
			}
			if _, err := os.Stat(filepath.Join(populated, "cgroup.procs")); err != nil {
				t.Fatalf("populated group was touched: %v", err)
			}
			rows, err := wslock.LoadHolders(m.cfg.StateDir)
			if err != nil {
				t.Fatal(err)
			}
			if len(rows) != 1 || rows[0].JobID != "job-busy" {
				t.Fatalf("refused holder was swept anyway: %+v", rows)
			}
		})
	}
}

// TestAdmitWorkspaceRefusesDeadRunningHolderOutsideDelegatedRoot pins the
// containment rule: a row whose cgroup path points anywhere outside this
// instance's delegated jobs subtree (an unrelated empty directory, a forged
// path) is unverifiable and refuses, however empty the target is.
func TestAdmitWorkspaceRefusesDeadRunningHolderOutsideDelegatedRoot(t *testing.T) {
	m := writableManager(t)
	root := t.TempDir()
	outside := filepath.Join(root, "outside")
	if err := os.MkdirAll(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	stageRunningHolder(t, m.cfg.StateDir, "job-foreign", outside, false)
	pinDelegatedJobsRoot(t, filepath.Join(root, "jobs"))

	err := m.admitWorkspace("workspace-write")
	if err == nil || !strings.Contains(err.Error(), "outside this instance's delegated jobs subtree") {
		t.Fatalf("outside-subtree admission = %v, want a refusal", err)
	}
	rows, err := wslock.LoadHolders(m.cfg.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].JobID != "job-foreign" {
		t.Fatalf("refused holder was swept anyway: %+v", rows)
	}
}
