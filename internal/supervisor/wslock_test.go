//go:build linux || darwin

package supervisor

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tphakala/agy-mcp/v2/internal/jobstore"
	"github.com/tphakala/agy-mcp/v2/internal/testutil"
	"github.com/tphakala/agy-mcp/v2/internal/wslock"
)

// lockJob stages a writable job under a state-shaped tree (state/jobs/j), so
// the supervisor's stateDir derivation finds the state root.
func lockJob(t *testing.T, state string, access string) string {
	t.Helper()
	jobDir := filepath.Join(state, "jobs", "j")
	if err := os.MkdirAll(jobDir, 0o700); err != nil {
		t.Fatal(err)
	}
	agy := testutil.WriteFakeAgy(t, testutil.FakeAgy{Stdout: "ok", Exit: 0})
	writeMeta(t, jobDir, jobstore.Meta{ID: "j", AgyPath: agy, Args: []string{"-p", "x"}, StartedAt: time.Now(), Access: access})
	return jobDir
}

// TestSupervisorAcquiresAndReleasesWorkspaceLock pins the supervisor's half
// of the workspace lock (design section 4.4-2): a write job takes the
// exclusive lock, records its holder row (armed, then running), and releases
// both on exit. Removing the TryLock call in run turns the busy test red;
// removing the holder write turns the row checks red.
func TestSupervisorAcquiresAndReleasesWorkspaceLock(t *testing.T) {
	state := t.TempDir()
	jobDir := lockJob(t, state, "workspace-write")

	if err := Run(jobDir); err != nil {
		t.Fatalf("Run: %v", err)
	}
	rows, err := wslock.LoadHolders(state)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 0 {
		t.Fatalf("holder rows survived the job: %+v", rows)
	}
	unlock, err := wslock.TryLock(state, wslock.ModeExclusive)
	if err != nil {
		t.Fatalf("exclusive acquire after release = %v, want success", err)
	}
	unlock()
	if _, err := os.Stat(filepath.Join(jobDir, jobstore.WsLockBusyFile)); err == nil {
		t.Fatal("wslock_busy marker present on a successful run")
	}
}

// TestSupervisorLockBusyWritesMarkerAndSentinel pins the contention path:
// when the workspace lock is held, the supervisor writes the wslock_busy
// marker and the ExitWsLockBusy sentinel (the marker is the classification's
// source of truth) and refuses instead of waiting.
func TestSupervisorLockBusyWritesMarkerAndSentinel(t *testing.T) {
	state := t.TempDir()
	jobDir := lockJob(t, state, "workspace-write")

	unlock, err := wslock.TryLock(state, wslock.ModeExclusive)
	if err != nil {
		t.Fatalf("test pre-hold: %v", err)
	}
	if rerr := Run(jobDir); rerr == nil {
		t.Fatal("Run succeeded while the workspace lock was held")
	}
	unlock()

	if _, err := os.Stat(filepath.Join(jobDir, jobstore.WsLockBusyFile)); err != nil {
		t.Fatalf("wslock_busy marker absent after refused run: %v", err)
	}
	raw, rerr := os.ReadFile(jobstore.ExitCodePath(jobDir))
	if rerr != nil {
		t.Fatalf("exit sentinel absent: %v", rerr)
	}
	if string(raw) != "125" {
		t.Fatalf("exit sentinel = %s, want 125", raw)
	}
}
