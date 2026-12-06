//go:build linux || darwin

package wslock

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// TestTryLockExclusiveExcludesShared pins the core exclusion (design section
// 3.2): one exclusive holder excludes a shared acquirer, and a shared holder
// excludes an exclusive acquirer. Removing the non-blocking flag would hang
// here (the test's timeout is the red).
func TestTryLockExclusiveExcludesShared(t *testing.T) {
	dir := t.TempDir()
	unlockEx, err := TryLock(dir, ModeExclusive)
	if err != nil {
		t.Fatalf("exclusive acquire: %v", err)
	}
	defer unlockEx()
	if _, err := TryLock(dir, ModeShared); !errors.Is(err, ErrBusy) {
		t.Fatalf("shared acquire under exclusive = %v, want ErrBusy", err)
	}
}

// TestTryLockSharedConcurrent pins the shared half: two read-only holders
// coexist, which is what makes concurrent read-only jobs possible under the
// same served tree.
func TestTryLockSharedConcurrent(t *testing.T) {
	dir := t.TempDir()
	unlock1, err := TryLock(dir, ModeShared)
	if err != nil {
		t.Fatalf("first shared acquire: %v", err)
	}
	defer unlock1()
	unlock2, err := TryLock(dir, ModeShared)
	if err != nil {
		t.Fatalf("second shared acquire: %v", err)
	}
	defer unlock2()
	if _, err := TryLock(dir, ModeExclusive); !errors.Is(err, ErrBusy) {
		t.Fatalf("exclusive acquire under shared = %v, want ErrBusy", err)
	}
}

// TestReleaseFreesTheLock pins the release func: after release, another
// acquirer succeeds. Removing the LOCK_UN in the release turns this red
// (and the deferred close alone must NOT free the flock - the explicit unlock
// is what makes the release deterministic before process exit).
func TestReleaseFreesTheLock(t *testing.T) {
	dir := t.TempDir()
	unlock, err := TryLock(dir, ModeExclusive)
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	unlock()
	if _, err := TryLock(dir, ModeExclusive); err != nil {
		t.Fatalf("acquire after release = %v, want success", err)
	}
}

// TestAdmissionMutexSerializes pins the admission mutex: a second taker is
// busy, and release lets the next one in. The mutex exists so two admission
// decisions cannot interleave their registry sweeps.
func TestAdmissionMutexSerializes(t *testing.T) {
	dir := t.TempDir()
	release, err := AdmissionMutex(dir)
	if err != nil {
		t.Fatalf("first admission: %v", err)
	}
	if _, err := AdmissionMutex(dir); !errors.Is(err, ErrBusy) {
		t.Fatalf("second admission = %v, want ErrBusy", err)
	}
	release()
	release2, err := AdmissionMutex(dir)
	if err != nil {
		t.Fatalf("admission after release: %v", err)
	}
	release2()
}

// TestHolderRegistryRoundTripAndSweepOrdering pins the registry rows: write,
// read back (all fields survive), remove (absent row removal is not an
// error), and deterministic ordering by job id so a sweep's decisions are
// reproducible across runs.
func TestHolderRegistryRoundTripAndSweepOrdering(t *testing.T) {
	dir := t.TempDir()
	rows := []Holder{
		{JobID: "job-b", Mode: ModeShared, SupervisorPID: 2, SupervisorTicks: 222, BootID: "boot-2", WorkerState: WorkerRunning, CgroupPath: "/sys/fs/cgroup/x"},
		{JobID: "job-a", Mode: ModeExclusive, SupervisorPID: 1, SupervisorTicks: 111, BootID: "boot-1", WorkerState: WorkerArmed},
	}
	for _, h := range rows {
		if err := WriteHolder(dir, h); err != nil {
			t.Fatalf("write holder %s: %v", h.JobID, err)
		}
	}
	got, err := LoadHolders(dir)
	if err != nil {
		t.Fatalf("load holders: %v", err)
	}
	if len(got) != 2 || got[0].JobID != "job-a" || got[1].JobID != "job-b" {
		t.Fatalf("rows = %+v, want job-a before job-b", got)
	}
	a := got[0]
	if a.Mode != ModeExclusive || a.SupervisorPID != 1 || a.SupervisorTicks != 111 || a.BootID != "boot-1" || a.WorkerState != WorkerArmed {
		t.Fatalf("row a drifted: %+v", a)
	}
	b := got[1]
	if b.CgroupPath != "/sys/fs/cgroup/x" || b.WorkerState != WorkerRunning {
		t.Fatalf("row b drifted: %+v", b)
	}
	if err := RemoveHolder(dir, "job-a"); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if err := RemoveHolder(dir, "job-a"); err != nil {
		t.Fatalf("remove of absent row must be a no-op: %v", err)
	}
	got, _ = LoadHolders(dir)
	if len(got) != 1 || got[0].JobID != "job-b" {
		t.Fatalf("rows after remove = %+v", got)
	}
}

// TestLoadHoldersAbsentRegistryIsEmpty pins the fresh-state shape: no
// registry directory means no holders, not an error.
func TestLoadHoldersAbsentRegistryIsEmpty(t *testing.T) {
	got, err := LoadHolders(filepath.Join(t.TempDir(), "empty"))
	if err != nil || got != nil {
		t.Fatalf("absent registry = %v, %v; want nil, nil", got, err)
	}
}

// TestCorruptHolderRowSurfaces pins the sweep's fail-closed input: a row
// that cannot decode is surfaced as an error, never skipped, because
// unreadable residue is exactly what the admission sweep must refuse on.
func TestCorruptHolderRowSurfaces(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(holdersDir(dir), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(HolderPath(dir, "junk"), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadHolders(dir); err == nil {
		t.Fatal("corrupt row loaded without error; want a surfaced decode failure")
	}
}
