package manager

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tphakala/agy-mcp/v2/internal/jobstore"
	"github.com/tphakala/agy-mcp/v2/internal/policy"
)

// lookupJob stages an attributed, keyed job the ordinary way (a live-boot
// meta, a supervisor PID recorded the way StartJob records it before
// returning) and, when exit is non-nil, its terminal files: the out text and
// the exit sentinel. It returns the job dir.
func lookupJob(t *testing.T, m *Manager, id, key, caller string, pid int, exit *int, out string) string {
	t.Helper()
	dir, err := m.store.Create(jobstore.Meta{
		ID:             id,
		StartedAt:      time.Now(),
		BootID:         readBootID(),
		PID:            pid,
		IdempotencyKey: key,
		Caller:         caller,
	})
	if err != nil {
		t.Fatalf("create job %s: %v", id, err)
	}
	if out != "" {
		if err := os.WriteFile(jobstore.OutPath(dir), []byte(out), 0o600); err != nil {
			t.Fatalf("write out: %v", err)
		}
	}
	if exit != nil {
		if err := m.store.WriteExitCode(id, *exit); err != nil {
			t.Fatalf("write exit sentinel: %v", err)
		}
	}
	return dir
}

// lookupProtectedManager builds a protected managed-only manager with one
// ACL-shaped identity pair, mirroring the projection test fixture, but with
// the ACL rows omitted: the manager scopes by the CallerScope it is handed,
// and the auth layer's ACL is a tool-layer concern (see the mcptools HTTP
// test for that half).
func lookupProtectedManager(t *testing.T) (*Manager, string) {
	t.Helper()
	fp := "sha256:" + strings.Repeat("b", 64)
	pol := policy.Policy{
		Profile:             policy.ProfilePi,
		SessionPolicy:       policy.SessionPolicyManagedOnly,
		SnapshotFingerprint: fp,
	}
	return newManager(t, managerOpts{pol: pol, projectID: "proj-1", instanceID: "inst-1", snapshotFingerprint: fp}), fp
}

// TestLookupForKeyFindsOwnJob pins the positive half: the owner's key finds
// the job with its id, its terminal state and its result, and the answer is
// field-for-field the same status a scoped agy_status read reports, so the
// lookup cannot drift from the status machinery. It also pins the two
// timestamps a reconciliation loop compares. Removing the key comparison in
// LookupForKey turns this red.
func TestLookupForKeyFindsOwnJob(t *testing.T) {
	done := 0
	m := newManager(t, managerOpts{})
	lookupJob(t, m, "job-keyed", "retry-token-1", "pi-main", 424242, &done, "the answer")

	res, found, err := m.LookupForKey(CallerScope{Caller: "pi-main"}, "retry-token-1")
	if err != nil || !found {
		t.Fatalf("LookupForKey = (%v, %v), want found", res, err)
	}
	if res.JobID != "job-keyed" {
		t.Fatalf("JobID = %q, want job-keyed", res.JobID)
	}
	if res.Status.State != StateDone || res.Status.Result != "the answer" {
		t.Fatalf("status = %+v, want done with the staged result", res.Status)
	}
	if !res.CreatedAt.Equal(metaStartedAt(t, m, "job-keyed")) {
		t.Fatalf("CreatedAt = %v, want the meta's started_at", res.CreatedAt)
	}
	if res.FinishedAt.IsZero() {
		t.Fatal("a terminal job must carry a finished_at stamp")
	}

	// Field parity with the caller-scoped status read (same source, no drift).
	st, err := m.StatusForCaller(CallerScope{Caller: "pi-main"}, "job-keyed")
	if err != nil {
		t.Fatalf("StatusForCaller: %v", err)
	}
	if res.Status.State != st.State || res.Status.Result != st.Result ||
		res.Status.Partial != st.Partial || res.Status.FailureReason != st.FailureReason ||
		res.Status.ConversationID != st.ConversationID {
		t.Fatalf("lookup status %+v drifted from the scoped status %+v", res.Status, st)
	}

	// A repeated call answers identically: a pure read has nothing to
	// memoize and nothing to change.
	res2, found2, err2 := m.LookupForKey(CallerScope{Caller: "pi-main"}, "retry-token-1")
	if err2 != nil || !found2 || res2.JobID != res.JobID || res2.Status.State != res.Status.State {
		t.Fatalf("repeat lookup = (%+v, %v, %v), want the same answer", res2, found2, err2)
	}
}

// TestLookupForKeyUnknownKeyCreatesNothing pins NEG-1: an unknown key answers
// found=false, creates no job dir, and an empty key is refused outright.
// Removing the found=false fall-through (or the empty-key guard) turns this
// red.
func TestLookupForKeyUnknownKeyCreatesNothing(t *testing.T) {
	m := newManager(t, managerOpts{})
	before, err := m.store.List()
	if err != nil {
		t.Fatal(err)
	}
	if _, found, err := m.LookupForKey(CallerScope{Caller: "pi-main"}, "no-such-key"); found || err != nil {
		t.Fatalf("unknown key = (found=%v, err=%v), want found=false", found, err)
	}
	after, err := m.store.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(before) != len(after) {
		t.Fatalf("lookup changed the store: %d jobs before, %d after", len(before), len(after))
	}
	if _, _, err := m.LookupForKey(CallerScope{}, ""); err == nil {
		t.Fatal("empty key must be refused, not scanned")
	}
}

// TestLookupForKeyCallerScopeIsAbsolute pins the isolation half (design
// section 4.5): a foreign caller and an auditor carrying read_all read as
// found=false, indistinguishable from an unknown key, so nothing about
// another caller's jobs leaks. There is deliberately no read_all projection
// here: an auditor must not be able to enumerate other callers' job ids by
// their keys. Removing the caller comparison in LookupForKey turns every
// refusal in this test red.
func TestLookupForKeyCallerScopeIsAbsolute(t *testing.T) {
	m, fp := lookupProtectedManager(t)
	dir := lookupJob(t, m, "job-owned", "shared-shape-key", "pi-main", 424242, nil, "")
	writeOwnershipFingerprint(t, dir, "proj-1", "inst-1", fp)

	for _, tc := range []struct {
		name  string
		scope CallerScope
	}{
		{"foreign caller", CallerScope{Caller: "other-caller"}},
		{"read_all does not cross the line", CallerScope{Caller: "audit", ReadAll: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, found, err := m.LookupForKey(tc.scope, "shared-shape-key"); found || err != nil {
				t.Fatalf("out-of-scope lookup = (found=%v, err=%v), want found=false", found, err)
			}
		})
	}

	// The owner still finds it.
	if _, found, err := m.LookupForKey(CallerScope{Caller: "pi-main"}, "shared-shape-key"); err != nil || !found {
		t.Fatalf("owner lookup = (found=%v, err=%v), want found", found, err)
	}
	// The empty scope is the v1 single-tenant shape and reads unscoped, the
	// same pass-through StatusForCaller applies; it is reachable only where no
	// ACL resolved an identity, which is exactly when every job is this
	// caller's own.
	if _, found, err := m.LookupForKey(CallerScope{}, "shared-shape-key"); err != nil || !found {
		t.Fatalf("v1-shape lookup = (found=%v, err=%v), want found", found, err)
	}
}

// TestLookupForKeySkipsRemnantsAndForeignRecords pins the two skip rules the
// replay path shares, so a lookup and the retry it feeds cannot disagree: a
// record with no supervisor PID is a failed-creation remnant of a run that
// never started, and a record naming another deployment is not this
// instance's binding. Both read as found=false.
func TestLookupForKeySkipsRemnantsAndForeignRecords(t *testing.T) {
	t.Run("pid-0 remnant is skipped", func(t *testing.T) {
		m := newManager(t, managerOpts{})
		lookupJob(t, m, "job-remnant", "remnant-key", "", 0, nil, "")
		if _, found, err := m.LookupForKey(CallerScope{}, "remnant-key"); found || err != nil {
			t.Fatalf("remnant lookup = (found=%v, err=%v), want found=false", found, err)
		}
	})
	t.Run("foreign ownership record is skipped", func(t *testing.T) {
		m, _ := lookupProtectedManager(t)
		dir := lookupJob(t, m, "job-foreign", "foreign-key", "pi-main", 424242, nil, "")
		writeOwnershipFingerprint(t, dir, "other-proj", "other-inst", "sha256:"+strings.Repeat("c", 64))
		if _, found, err := m.LookupForKey(CallerScope{Caller: "pi-main"}, "foreign-key"); found || err != nil {
			t.Fatalf("foreign-record lookup = (found=%v, err=%v), want found=false", found, err)
		}
	})
}

// TestLookupForKeyWritesNothing pins the red line with a tree fingerprint,
// the same proof the projection test uses: repeated lookups change nothing in
// the job dir (no collected marker, no session record, no mtime anywhere),
// and the job is not marked collected. Removing any write the lookup path
// still performs turns the fingerprint comparison red.
func TestLookupForKeyWritesNothing(t *testing.T) {
	m, fp := lookupProtectedManager(t)
	done := 0
	dir := lookupJob(t, m, "job-frozen", "frozen-key", "pi-main", 424242, &done, "frozen answer")
	writeOwnershipFingerprint(t, dir, "proj-1", "inst-1", fp)

	_, found, err := m.LookupForKey(CallerScope{Caller: "pi-main"}, "frozen-key")
	if err != nil || !found {
		t.Fatalf("first lookup: found=%v err=%v", found, err)
	}
	dir, err = m.store.Dir("job-frozen")
	if err != nil {
		t.Fatal(err)
	}
	before := treeFingerprint(t, dir)
	for range 3 {
		if _, found, err := m.LookupForKey(CallerScope{Caller: "pi-main"}, "frozen-key"); err != nil || !found {
			t.Fatalf("repeat lookup: found=%v err=%v", found, err)
		}
	}
	after := treeFingerprint(t, dir)
	if len(before) != len(after) {
		t.Fatalf("lookup changed the job tree: %d entries before, %d after", len(before), len(after))
	}
	for k := range before {
		if _, ok := after[k]; !ok {
			t.Fatalf("lookup touched %s (mtime or content changed)", k)
		}
	}
	if m.Collected("job-frozen") {
		t.Fatal("lookup recorded the collected marker; only a tool returning the outcome may")
	}
}

// TestLookupForKeyManagedOnlyNeverMints pins the session-side red line: under
// managed-only, a lookup on a completed first turn whose handle was never
// issued reports no conversation id and writes no session record; once the
// owner's own status read has issued the handle, the lookup returns exactly
// that handle and still writes nothing. Removing the allowMint=false in
// presentConversationIDReadOnly (or the read-only gate's use in LookupForKey)
// turns both halves red.
func TestLookupForKeyManagedOnlyNeverMints(t *testing.T) {
	root, _ := policyRoot(t)
	m := newManagedManager(t, root, "proj-1", "inst-1", "fp-1")
	stageDoneConversation(t, m, "job-mo", "native-mo-1", "proj-1", "inst-1", "fp-1")
	if err := m.store.UpdateMeta(withKeyAndCaller(t, m, "job-mo", "mo-key", "pi-main")); err != nil {
		t.Fatal(err)
	}

	res, found, err := m.LookupForKey(CallerScope{Caller: "pi-main"}, "mo-key")
	if err != nil || !found {
		t.Fatalf("lookup: found=%v err=%v", found, err)
	}
	if res.Status.ConversationID != "" {
		t.Fatalf("un-minted lookup reported conversation %q; a pure read must withhold it", res.Status.ConversationID)
	}
	handles, err := jobstore.ListSessionHandles(m.cfg.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(handles) != 0 {
		t.Fatalf("lookup minted session handles: %v", handles)
	}

	// The owner's ordinary status read mints; afterwards the lookup reports
	// the same handle without adding records.
	st, err := m.Status("job-mo")
	if err != nil {
		t.Fatal(err)
	}
	handle := st.ConversationID
	if handle == "" {
		t.Fatal("owner status read did not mint the done first turn's handle")
	}
	res, found, err = m.LookupForKey(CallerScope{Caller: "pi-main"}, "mo-key")
	if err != nil || !found {
		t.Fatalf("second lookup: found=%v err=%v", found, err)
	}
	if res.Status.ConversationID != handle {
		t.Fatalf("lookup reported %q, want the already-minted handle %q", res.Status.ConversationID, handle)
	}
	handles, err = jobstore.ListSessionHandles(m.cfg.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(handles) != 1 || handles[0] != handle {
		t.Fatalf("session index holds %v, want exactly [%s]", handles, handle)
	}
}

// TestLookupForKeyErrorShapes pins the error half: a job dir whose meta
// cannot be read is skipped with a log rather than failing the scan, so one
// rotten dir never breaks lookups for every other job. The answer is still
// safe: found=false sends the caller back to the replay path, whose own scan
// (findIdempotentJob) fails closed on the same dir, so no duplicate job can
// slip through.
func TestLookupForKeyErrorShapes(t *testing.T) {
	m := newManager(t, managerOpts{})
	done := 0
	lookupJob(t, m, "job-broken", "broken-key", "pi-main", 424242, &done, "answer")
	brokenDir, err := m.store.Dir("job-broken")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(brokenDir, jobstore.MetaFile), []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, found, err := m.LookupForKey(CallerScope{Caller: "pi-main"}, "broken-key"); found || err != nil {
		t.Fatalf("unreadable matched job = (found=%v, err=%v), want a found=false skip", found, err)
	}
}

// metaStartedAt reads a job's started_at back from meta.
func metaStartedAt(t *testing.T, m *Manager, id string) time.Time {
	t.Helper()
	meta, err := m.store.Load(id)
	if err != nil {
		t.Fatalf("load meta %s: %v", id, err)
	}
	return meta.StartedAt
}

// withKeyAndCaller returns a copy of a job's meta carrying an idempotency key
// and caller, for staging helper shapes that build on existing fixtures.
func withKeyAndCaller(t *testing.T, m *Manager, id, key, caller string) jobstore.Meta {
	t.Helper()
	meta, err := m.store.Load(id)
	if err != nil {
		t.Fatalf("load meta %s: %v", id, err)
	}
	meta.IdempotencyKey = key
	meta.Caller = caller
	meta.PID = 424242
	return meta
}
