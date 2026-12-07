//go:build linux || darwin

package supervisor

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tphakala/agy-mcp/v2/internal/jobstore"
	"github.com/tphakala/agy-mcp/v2/internal/testutil"
)

// TestAuditTrailCompleteBeforeSentinel pins the ordering contract (design
// section 4.4-5): a successful run's audit.json closes with audit_complete
// and exists before the exit sentinel is consulted - the audit file is
// present alongside the sentinel after the run.
func TestAuditTrailCompleteBeforeSentinel(t *testing.T) {
	dir := t.TempDir()
	agy := testutil.WriteFakeAgy(t, testutil.FakeAgy{Stdout: "ok", Exit: 0})
	writeMeta(t, dir, jobstore.Meta{ID: "j", AgyPath: agy, Args: []string{"-p", "x"}, StartedAt: time.Now()})
	if err := Run(dir); err != nil {
		t.Fatalf("Run: %v", err)
	}
	b, err := os.ReadFile(jobstore.AuditPath(dir))
	if err != nil {
		t.Fatalf("audit.json absent: %v", err)
	}
	var a auditTrail
	if err := json.Unmarshal(b, &a); err != nil {
		t.Fatalf("decode audit: %v", err)
	}
	if !a.AuditComplete {
		t.Fatalf("audit_complete = false; phases = %v", a.Phases)
	}
	// The armed phase belongs to the writable pipeline (the holder row) and
	// released to its handshake gate; a v1-shaped job (no recorded access,
	// plain exec, no handshake) trails spawned and terminal only.
	for _, want := range []string{"spawned", "terminal"} {
		found := false
		for _, p := range a.Phases {
			if p == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("phase %q missing from %v", want, a.Phases)
		}
	}
}

// TestFailSpawnWritesSimplifiedAudit pins the spawn-failure half of the
// two-way split: the simplified record names spawn_failed, closes complete,
// and writes the exit sentinel after the audit.
func TestFailSpawnWritesSimplifiedAudit(t *testing.T) {
	dir := t.TempDir()
	if err := failSpawn(dir, "j", os.ErrNotExist); err == nil {
		t.Fatal("failSpawn must return its error")
	}
	b, err := os.ReadFile(jobstore.AuditPath(dir))
	if err != nil {
		t.Fatalf("audit.json absent: %v", err)
	}
	var a auditTrail
	if err := json.Unmarshal(b, &a); err != nil {
		t.Fatalf("decode audit: %v", err)
	}
	if !a.AuditComplete || len(a.Phases) != 1 || a.Phases[0] != "spawn_failed" {
		t.Fatalf("simplified audit drifted: %+v", a)
	}
}

// TestAuditIncompleteMarkerOnWriteFailure pins the middle audit state: when
// the trail cannot be written, the audit_incomplete marker lands instead
// (best effort), keeping the three-state contract explicit on disk.
func TestAuditIncompleteMarkerOnWriteFailure(t *testing.T) {
	dir := t.TempDir()
	// Make the audit path a directory: the write fails, the marker path stays
	// writable.
	if err := os.MkdirAll(jobstore.AuditPath(dir), 0o700); err != nil {
		t.Fatal(err)
	}
	a := auditTrail{JobID: "j", Started: time.Now().UTC(), AuditComplete: true}
	a.write(dir)
	if _, err := os.Stat(filepath.Join(dir, jobstore.AuditIncompleteFile)); err != nil {
		t.Fatalf("audit_incomplete marker absent after failed trail write: %v", err)
	}
}

// TestCloseTerminalAuditFailureMarksIncomplete pins the terminal failure
// half of the state machine: a failed capture leaves audit_complete false and
// writes audit_incomplete, while the caller still proceeds to the sentinel.
func TestCloseTerminalAuditFailureMarksIncomplete(t *testing.T) {
	dir := t.TempDir()
	trail := auditTrail{JobID: "j", Started: time.Now().UTC()}
	meta := jobstore.Meta{ID: "j", ExportRoot: filepath.Join(dir, "missing-source"), GitPath: "/usr/bin/git"}
	closeTerminalAudit(&trail, meta, dir)
	if trail.AuditComplete {
		t.Fatal("failed terminal capture closed a complete audit")
	}
	if _, err := os.Stat(filepath.Join(dir, jobstore.AuditIncompleteFile)); err != nil {
		t.Fatalf("audit_incomplete marker absent: %v", err)
	}
	trail.write(dir)
	if _, err := os.Stat(jobstore.AuditPath(dir)); err != nil {
		t.Fatalf("incomplete trail was not persisted: %v", err)
	}
}
