package manager

import (
	"path/filepath"
	"testing"

	"github.com/tphakala/agy-mcp/v2/internal/jobstore"
)

// TestWsLockBusyClassification pins the admission-refusal classification
// (design section 4.4-2): a job dir carrying the wslock_busy marker and the
// synthetic exit sentinel derives state=failed with
// failure_reason=wslock_busy, while the bare sentinel without the marker
// does NOT classify as wslock_busy (the marker, not the code, is the
// classification's source of truth). Removing the marker check in
// statusFromExitCode turns the first half red.
func TestWsLockBusyClassification(t *testing.T) {
	m := newManager(t, managerOpts{})
	id := "job-wslock-busy"
	dir := createJob(t, m, id)

	// Marker + sentinel: the synthetic admission refusal shape.
	if err := jobstore.WriteWsLockBusyDir(dir); err != nil {
		t.Fatalf("write marker: %v", err)
	}
	if err := jobstore.WriteExitCodeDir(dir, jobstore.ExitWsLockBusy); err != nil {
		t.Fatalf("write sentinel: %v", err)
	}
	st, err := m.Status(id)
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	if st.State != StateFailed {
		t.Fatalf("state = %q, want failed", st.State)
	}
	if st.FailureReason != ReasonWsLockBusy {
		t.Fatalf("failure_reason = %q, want wslock_busy", st.FailureReason)
	}

	// Bare sentinel without the marker: the code alone must not classify as
	// wslock_busy (it lands on the generic non-zero handling instead).
	m2 := newManager(t, managerOpts{})
	id2 := "job-wslock-bare"
	dir2 := createJob(t, m2, id2)
	if err := jobstore.WriteExitCodeDir(dir2, jobstore.ExitWsLockBusy); err != nil {
		t.Fatalf("write sentinel: %v", err)
	}
	st2, err := m2.Status(id2)
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	if st2.FailureReason == ReasonWsLockBusy {
		t.Fatal("bare sentinel classified as wslock_busy without the marker")
	}

	// Marker without sentinel: the job is not terminal by the sentinel rule,
	// so the marker must not flip a still-running job.
	m3 := newManager(t, managerOpts{})
	id3 := "job-wslock-marker-only"
	dir3 := createJob(t, m3, id3)
	if err := jobstore.WriteWsLockBusyDir(dir3); err != nil {
		t.Fatal(err)
	}
	st3, err := m3.Status(id3)
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	if st3.State == StateFailed && st3.FailureReason == ReasonWsLockBusy {
		t.Fatal("marker alone classified a job with no completion sentinel")
	}
}

// TestWsLockBusyFileIsJobDirContract pins the file-name constant: the marker
// joins the job-directory file contract, so a writer spelling the literal
// instead of the constant is caught by the contract test rather than by
// integration.
func TestWsLockBusyFileIsJobDirContract(t *testing.T) {
	if jobstore.WsLockBusyFile != "wslock_busy" {
		t.Fatalf("marker name drifted: %q", jobstore.WsLockBusyFile)
	}
	if filepath.Base(jobstore.WsLockBusyPath("/j")) != jobstore.WsLockBusyFile {
		t.Fatalf("WsLockBusyPath does not join the marker name: %q", jobstore.WsLockBusyPath("/j"))
	}
}

// TestGitShapeDegradedClassification pins the job-dir marker as the source of
// truth for the shape refusal, analogous to wslock_busy.
func TestGitShapeDegradedClassification(t *testing.T) {
	m := newManager(t, managerOpts{})
	id := "job-git-shape"
	dir := createJob(t, m, id)
	if err := jobstore.WriteGitShapeDegradedDir(dir); err != nil {
		t.Fatal(err)
	}
	if err := jobstore.WriteExitCodeDir(dir, jobstore.ExitSpawnFail); err != nil {
		t.Fatal(err)
	}
	st, err := m.Status(id)
	if err != nil {
		t.Fatal(err)
	}
	if st.State != StateFailed || st.FailureReason != ReasonGitShapeDegraded {
		t.Fatalf("shape refusal = %+v", st)
	}
}
