package manager

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/tphakala/agy-mcp/v2/internal/jobstore"
)

// TestRestoreWritesAuditMissing pins the third audit state (design section
// 4.4-5): a dead supervisor with no completion sentinel and no audit trail
// gets the audit_missing marker written by the startup recovery, so every
// dead job carries an explicit audit state. Removing the marker write in
// restoreEvaluate turns this red.
func TestRestoreWritesAuditMissing(t *testing.T) {
	m := newManager(t, managerOpts{})
	id := "job-audit-missing"
	dir := createJob(t, m, id)
	// createJob's meta carries this process's boot id and a now timestamp,
	// but no PID: processAlive fails on PID <= 0, modeling a dead supervisor.
	m.RestoreAndCollect()
	if _, err := os.Stat(filepath.Join(dir, jobstore.AuditMissingFile)); err != nil {
		t.Fatalf("audit_missing marker absent after restore of a dead job: %v", err)
	}
	// Idempotent: a second restore does not disturb the marker.
	m.RestoreAndCollect()
	if _, err := os.Stat(filepath.Join(dir, jobstore.AuditMissingFile)); err != nil {
		t.Fatalf("audit_missing marker disturbed by a second restore: %v", err)
	}
}

// TestRestoreKeepsClosedAudit pins the contrast: a job with an audit trail
// (and no sentinel) still gets its marker only from the missing path - the
// trail's presence means the supervisor closed it, and restore must not
// stamp audit_missing over a closed trail.
func TestRestoreKeepsClosedAudit(t *testing.T) {
	m := newManager(t, managerOpts{})
	id := "job-audit-closed"
	dir := createJob(t, m, id)
	if err := jobstore.WriteAuditDir(dir, []byte(`{"audit_complete":true}`)); err != nil {
		t.Fatal(err)
	}
	m.RestoreAndCollect()
	if _, err := os.Stat(filepath.Join(dir, jobstore.AuditMissingFile)); err == nil {
		t.Fatal("audit_missing stamped over a closed trail")
	}
}
