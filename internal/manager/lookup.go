package manager

import (
	"fmt"
	"log"
	"time"
)

// LookupResult is the read-only answer to a lookup by idempotency_key: the
// job's identity, its status projection, and the two wall-clock stamps a
// reconciliation loop needs. Status is the same shape agy_status reads, with
// the conversation id passed through the read-only output gate (see
// presentConversationIDReadOnly), so carrying it never writes.
type LookupResult struct {
	JobID  string
	Status Status
	// CreatedAt is the job's creation time (meta's started_at stamp).
	CreatedAt time.Time
	// FinishedAt is the mtime of the job's terminal marker (exit sentinel,
	// result, out or err, whichever exists first); zero while the job has
	// not finished.
	FinishedAt time.Time
}

// LookupForKey finds the caller's own job bound to an idempotency_key, as a
// pure read. It is the reconciliation side of the retry token: a caller whose
// agy_run response was lost before the job_id was recorded asks again by the
// key, and gets the existing job or found=false, never a new run. Nothing here
// creates a job, resumes one, or changes any job's state: every file access is
// a read, no collected marker is recorded, and the conversation id passes
// through the gate variant that cannot mint, conclude or bind a session
// handle.
//
// Scoping is absolute (design section 4.5): a scoped caller is matched only
// against jobs that carry its own caller id. Unlike StatusForCaller there is
// no read_all projection here, so an auditor cannot enumerate other callers'
// job ids by their keys; a foreign or v1-shaped (unattributed) record reads
// exactly like an unknown key, so the answer leaks nothing about other
// callers. The empty scope is the v1 single-tenant shape and passes through
// unscoped, like every other caller-scoped read.
//
// The skips mirror findIdempotentJob, so a lookup and the retry it feeds stay
// consistent: a record naming another deployment is skipped (the state dir
// should never hold one; this is the defensive second line), and a record
// that never recorded a supervisor PID is skipped because it is a
// failed-creation remnant of a run that never started, which a retry with the
// same key would also not replay. One unreadable job dir is skipped with a
// log rather than failing the scan: unlike the creation path, where a false
// not-found could create a duplicate job, here the worst case is a found=false
// that sends the caller back through findIdempotentJob, which still fails
// closed on the unreadable dir.
func (m *Manager) LookupForKey(scope CallerScope, key string) (LookupResult, bool, error) {
	if key == "" {
		return LookupResult{}, false, fmt.Errorf("idempotency_key must be a non-empty string")
	}
	ids, err := m.store.List()
	if err != nil {
		return LookupResult{}, false, fmt.Errorf("scan jobs for idempotency_key %q: %w", key, err)
	}
	for _, id := range ids {
		meta, err := m.store.Load(id)
		if err != nil {
			log.Printf("lookup by key: skipping job %s with unreadable meta: %v", id, err)
			continue
		}
		if meta.IdempotencyKey != key {
			continue
		}
		if scope.Caller != "" && meta.Caller != scope.Caller {
			continue
		}
		if err := m.ownershipRefused(id); err != nil {
			continue
		}
		if meta.PID == 0 {
			continue
		}
		st, err := m.status(id)
		if err != nil {
			return LookupResult{}, false, fmt.Errorf("read job %s status for idempotency_key %q: %w", id, key, err)
		}
		st.ConversationID = m.presentConversationIDReadOnly(st.ConversationID)
		finished, _ := m.store.CompletedAt(id)
		return LookupResult{JobID: id, Status: st, CreatedAt: meta.StartedAt, FinishedAt: finished}, true, nil
	}
	return LookupResult{}, false, nil
}
