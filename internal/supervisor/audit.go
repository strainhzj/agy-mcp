package supervisor

import (
	"encoding/json"
	"time"

	"github.com/tphakala/agy-mcp/v2/internal/jobstore"
)

// auditTrail is the baseline audit record the supervisor builds while the job
// runs (design section 4.4-5, baseline state machine): one ordered phase list
// from armed through release, closed at the terminal point with
// audit_complete before the exit sentinel. A spawn failure closes the trail
// with the spawn_failed phase and a simplified record (the two-way split:
// a job whose worker never started has no stream, no capture and no
// delegated group to audit, so the short record is the complete one).
type auditTrail struct {
	JobID   string    `json:"job_id"`
	Started time.Time `json:"started_at"`
	Phases  []string  `json:"phases"`
	// AuditComplete is true only when the supervisor closed every phase it
	// opened and the trail was written before the completion sentinel. A
	// supervisor that dies mid-run leaves no trail at all, which the
	// manager's recovery records as audit_missing - the third audit state.
	AuditComplete bool `json:"audit_complete"`
	// BaselineReceipt and TerminalReceipt identify the trusted capture
	// generations when the deployment enabled copy capture.
	BaselineReceipt string   `json:"baseline_receipt,omitempty"`
	TerminalReceipt string   `json:"terminal_receipt,omitempty"`
	OpsUnresolved   []string `json:"ops_unresolved,omitempty"`
	Error           string   `json:"error,omitempty"`
}

// phase appends one lifecycle phase.
func (a *auditTrail) phase(name string) {
	a.Phases = append(a.Phases, name)
}

// write persists the trail before the exit sentinel. A write failure writes
// the audit_incomplete marker (best effort): the job then carries an explicit
// unusable-audit state instead of a trail that silently ends early.
func (a *auditTrail) write(jobDir string) {
	b, err := json.Marshal(a)
	if err != nil {
		_ = jobstore.WriteAuditIncompleteDir(jobDir)
		return
	}
	if err := jobstore.WriteAuditDir(jobDir, b); err != nil {
		_ = jobstore.WriteAuditIncompleteDir(jobDir)
	}
}

// failSpawn records the spawn-failure half of the two-way split: a
// simplified audit (spawn_failed, complete) and the exit sentinel, in that
// order. The caller returns the wrapped error.
func failSpawn(jobDir string, id string, err error) error {
	a := auditTrail{JobID: id, Started: time.Now().UTC(), AuditComplete: true, Error: err.Error()}
	a.phase("spawn_failed")
	a.write(jobDir)
	_ = jobstore.WriteExitCodeDir(jobDir, jobstore.ExitSpawnFail)
	return err
}

// closeTerminalAudit performs the terminal capture half of the audit state
// machine. Capture failure marks the audit incomplete but never suppresses the
// job's completion sentinel.
func closeTerminalAudit(trail *auditTrail, meta jobstore.Meta, jobDir string) {
	trail.phase("terminal")
	if meta.ExportRoot == "" {
		trail.AuditComplete = true
		return
	}
	receipt, err := captureGeneration(meta, jobDir, "terminal")
	if err != nil {
		trail.phase("terminal_capture_failed")
		_ = jobstore.WriteAuditIncompleteDir(jobDir)
		return
	}
	trail.TerminalReceipt = receipt
	trail.phase("terminal_captured")
	trail.AuditComplete = true
}
