// Path B session-state capture tests (docs/pi-sandbox-hardening.md §3 T6,
// §4.7 Phase 3): the whitelist contract, the per-handle cap, the outbox
// lifecycle (promote on a matching DONE, discard otherwise), the
// returned-conversation consistency guard that invalidates a silently forked
// session, the injection staging, and the GC lifecycle. Each test names the
// production branch whose removal turns it red, per the repo's test rule.
package manager

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/tphakala/agy-mcp/v2/internal/jobstore"
	"github.com/tphakala/agy-mcp/v2/internal/streamjson"
)

// liveTicks returns the caller's own start-time ticks, so a test fixture can
// stage a job whose liveness triple (boot id, pid, starttime) names this very
// process: alive for as long as the test runs.
func liveTicks(t *testing.T) uint64 {
	t.Helper()
	ticks, ok := readStartTimeTicks(os.Getpid())
	if !ok {
		t.Fatalf("read start-time ticks for pid %d", os.Getpid())
	}
	return ticks
}

// writeGeminiFile creates one file under a fake worker .gemini root.
func writeGeminiFile(t *testing.T, root, rel, content string) {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

// stageOutbox writes an outbox directory for jobID bound to handle, with one
// whitelisted and one non-whitelisted file: the shape a worker's capture
// leaves behind.
func stageOutbox(t *testing.T, m *Manager, jobID, handle string) {
	t.Helper()
	outbox := filepath.Join(m.sessionOutDir(), jobID)
	writeGeminiFile(t, outbox, "antigravity-cli/conversations/conv-1.db", "db")
	writeGeminiFile(t, outbox, "antigravity-cli/settings.json", "must-not-spread")
	if err := m.markContinuation(jobID, handle); err != nil {
		t.Fatalf("mark outbox: %v", err)
	}
}

// stageSessionRecord gives a handle a resolvable record owned by the test
// deployment.
func stageSessionRecord(t *testing.T, m *Manager, handle, nativeID string) jobstore.SessionRecord {
	t.Helper()
	rec := jobstore.SessionRecord{
		Contract:            jobstore.SessionRecordContract,
		Handle:              handle,
		ProjectID:           "proj-1",
		InstanceID:          "inst-1",
		SnapshotFingerprint: "fp-1",
		NativeID:            nativeID,
		FirstJobID:          "first",
		CreatedAt:           time.Now().Add(-time.Hour),
		ExpiresAt:           time.Now().Add(time.Hour),
	}
	writeSessionRecordT(t, m, rec)
	return rec
}

// TestSessionPathAllowed pins the capture whitelist: the T6-measured session
// files are in, credentials, settings, hooks, logs and presence locks are
// out. Removing a branch of sessionPathAllowed (or a whitelist entry) turns
// this red.
func TestSessionPathAllowed(t *testing.T) {
	allowed := []string{
		"antigravity-cli/brain/bfed/0000.jsonl",
		"antigravity-cli/conversations/bfed.db",
		"antigravity-cli/implicit/875e.pb",
		"antigravity-cli/jetbox_summaries_proto.pb",
		"antigravity-cli/cache/last_conversations.json",
	}
	for _, rel := range allowed {
		if !sessionPathAllowed(rel) {
			t.Errorf("sessionPathAllowed(%q) = false, want true", rel)
		}
	}
	denied := []string{
		"antigravity-cli/antigravity-oauth-token",
		"antigravity-cli/settings.json",
		"antigravity-cli/oauth_refreshed.json",
		"antigravity-cli/log/cli-20261204.log",
		"antigravity-cli/presence/bfed.lock",
		"antigravity-cli/agent/hooks/settings.json",
		".agents/hooks.json",
		"completely/unrelated",
	}
	for _, rel := range denied {
		if sessionPathAllowed(rel) {
			t.Errorf("sessionPathAllowed(%q) = true, want false", rel)
		}
	}
}

// TestCopyWhitelistedTreeSkipsAndCaps: the copier keeps exactly the
// whitelist, drops everything else, and refuses a capture over the per-handle
// cap instead of storing a partial one. Removing the cap check in
// copyWhitelistedTree turns the oversize half red.
func TestCopyWhitelistedTreeSkipsAndCaps(t *testing.T) {
	src := t.TempDir()
	writeGeminiFile(t, src, "antigravity-cli/conversations/a.db", "data")
	writeGeminiFile(t, src, "antigravity-cli/settings.json", "junk")
	writeGeminiFile(t, src, "unrelated.txt", "junk")
	dst := t.TempDir()
	total, err := copyWhitelistedTree(src, dst)
	if err != nil {
		t.Fatalf("copy: %v", err)
	}
	if total != int64(len("data")) {
		t.Fatalf("total = %d, want %d", total, len("data"))
	}
	if _, err := os.Stat(filepath.Join(dst, "antigravity-cli", "conversations", "a.db")); err != nil {
		t.Fatalf("whitelisted file missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dst, "antigravity-cli", "settings.json")); !os.IsNotExist(err) {
		t.Fatalf("non-whitelisted file spread to the store: %v", err)
	}

	// Oversize: a single whitelisted file over the cap fails the copy.
	big := t.TempDir()
	writeGeminiFile(t, big, "antigravity-cli/conversations/big.db", string(make([]byte, maxSessionStateBytes+1)))
	if _, err := copyWhitelistedTree(big, t.TempDir()); err == nil {
		t.Fatal("oversize capture accepted, want an error")
	}
}

// TestSyncPromotesMatchingDoneCapture: a completed continuation whose
// returned conversation matches the handle promotes its whitelisted capture
// into the store (and only the whitelisted files). Removing the promotion
// call in processOutbox turns this red.
func TestSyncPromotesMatchingDoneCapture(t *testing.T) {
	root, _ := policyRoot(t)
	m := newManagedManager(t, root, "proj-1", "inst-1", "fp-1")
	const handle = "ah11111111111111111111111111111111"
	stageSessionRecord(t, m, handle, "native-conv-1")
	stageDoneConversation(t, m, "cont-1", "native-conv-1", "proj-1", "inst-1", "fp-1")
	stageOutbox(t, m, "cont-1", handle)

	m.syncSessionState(handle)

	stateDir, err := jobstore.SessionStateDir(m.cfg.StateDir, handle)
	if err != nil {
		t.Fatalf("state dir: %v", err)
	}
	if _, err := os.Stat(filepath.Join(stateDir, "antigravity-cli", "conversations", "conv-1.db")); err != nil {
		t.Fatalf("promoted capture missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(stateDir, "antigravity-cli", "settings.json")); !os.IsNotExist(err) {
		t.Fatalf("non-whitelisted file promoted: %v", err)
	}
	if _, err := os.Stat(filepath.Join(m.sessionOutDir(), "cont-1")); !os.IsNotExist(err) {
		t.Fatalf("consumed outbox left behind: %v", err)
	}
}

// TestSyncDropsFailedAndForkedCaptures: a failed run's capture is discarded
// (the store keeps the last good subset), and a DONE run that reports a
// different conversation (the T6-measured silent fork) invalidates the whole
// handle. Removing the State != Done branch or the mismatch branch in
// processOutbox turns this red.
func TestSyncDropsFailedAndForkedCaptures(t *testing.T) {
	root, _ := policyRoot(t)
	m := newManagedManager(t, root, "proj-1", "inst-1", "fp-1")
	const handle = "ah22222222222222222222222222222222"
	stageSessionRecord(t, m, handle, "native-conv-1")

	// Previous good state, so a drop is observable as "store unchanged".
	prev := filepath.Join(m.sessionOutDir(), "setup")
	if err := os.MkdirAll(prev, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	writeGeminiFile(t, prev, "antigravity-cli/conversations/old.db", "old")
	m.promoteSessionOutbox(handle, "setup", prev)
	stateDir, err := jobstore.SessionStateDir(m.cfg.StateDir, handle)
	if err != nil {
		t.Fatalf("state dir: %v", err)
	}

	// Failed continuation (exit sentinel 1): capture discarded, store intact.
	dir, err := m.store.Create(jobstore.Meta{ID: "failed", StartedAt: time.Now(), BootID: readBootID()})
	if err != nil {
		t.Fatalf("create job: %v", err)
	}
	writeOwnershipFingerprint(t, dir, "proj-1", "inst-1", "fp-1")
	writeResultPayload(t, dir, streamjson.Result{ConversationID: "native-conv-1", Status: streamjson.StatusSuccess, Response: "partial"})
	if err := m.store.WriteExitCode("failed", 1); err != nil {
		t.Fatalf("sentinel: %v", err)
	}
	stageOutbox(t, m, "failed", handle)
	m.syncSessionState(handle)
	if _, err := os.Stat(filepath.Join(stateDir, "antigravity-cli", "conversations", "old.db")); err != nil {
		t.Fatalf("failed capture clobbered the previous subset: %v", err)
	}

	// Forked continuation: DONE with a different conversation id; the whole
	// handle must be invalidated.
	stageDoneConversation(t, m, "forked", "forked-conv-9", "proj-1", "inst-1", "fp-1")
	stageOutbox(t, m, "forked", handle)
	m.syncSessionState(handle)
	if _, err := jobstore.ReadSessionRecord(m.cfg.StateDir, handle); !os.IsNotExist(err) {
		t.Fatalf("forked handle record still present: %v", err)
	}
	if _, err := os.Stat(stateDir); !os.IsNotExist(err) {
		t.Fatalf("forked handle state still present: %v", err)
	}
}

// TestConcludeContinuationGuardsTheReturnedID: the output gate for a
// finished continuation returns the handle only when the run's conversation
// matches the handle's native id, and withholds it (invalidating the handle)
// on a mismatch. Removing the mismatch branch in concludeContinuation turns
// this red.
func TestConcludeContinuationGuardsTheReturnedID(t *testing.T) {
	root, _ := policyRoot(t)
	m := newManagedManager(t, root, "proj-1", "inst-1", "fp-1")
	const handle = "ah33333333333333333333333333333333"
	stageSessionRecord(t, m, handle, "native-conv-1")
	if err := m.markContinuation("cont-9", handle); err != nil {
		t.Fatalf("mark: %v", err)
	}

	if got := m.concludeContinuation("cont-9", handle, "forked-conv-2"); got != "" {
		t.Fatalf("forked continuation returned %q, want \"\"", got)
	}
	if _, err := jobstore.ReadSessionRecord(m.cfg.StateDir, handle); !os.IsNotExist(err) {
		t.Fatalf("forked handle record still present: %v", err)
	}

	// A matching continuation returns the handle and keeps the record.
	stageSessionRecord(t, m, handle, "native-conv-1")
	stageDoneConversation(t, m, "cont-10", "native-conv-1", "proj-1", "inst-1", "fp-1")
	if err := m.markContinuation("cont-10", handle); err != nil {
		t.Fatalf("mark: %v", err)
	}
	if got := m.concludeContinuation("cont-10", handle, "native-conv-1"); got != handle {
		t.Fatalf("matching continuation returned %q, want %q", got, handle)
	}
	if _, err := jobstore.ReadSessionRecord(m.cfg.StateDir, handle); err != nil {
		t.Fatalf("matching handle record vanished: %v", err)
	}
}

// TestPrepareSessionInjectionStagesSubset: a continuation spawn stages the
// handle's stored subset (whitelist-filtered) into sessions-live/current.
// Removing the staging in prepareSessionInjection turns this red.
func TestPrepareSessionInjectionStagesSubset(t *testing.T) {
	root, _ := policyRoot(t)
	m := newManagedManager(t, root, "proj-1", "inst-1", "fp-1")
	const handle = "ah44444444444444444444444444444444"
	stateDir, err := jobstore.SessionStateDir(m.cfg.StateDir, handle)
	if err != nil {
		t.Fatalf("state dir: %v", err)
	}
	writeGeminiFile(t, stateDir, "antigravity-cli/conversations/conv-1.db", "db")
	writeGeminiFile(t, stateDir, "antigravity-cli/settings.json", "must-not-inject")

	if err := m.prepareSessionInjection("cont-11", handle); err != nil {
		t.Fatalf("prepare: %v", err)
	}
	live := filepath.Join(m.sessionLiveDir(), sessionCurrentName)
	if _, err := os.Stat(filepath.Join(live, "antigravity-cli", "conversations", "conv-1.db")); err != nil {
		t.Fatalf("injected subset missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(live, "antigravity-cli", "settings.json")); !os.IsNotExist(err) {
		t.Fatalf("non-whitelisted file injected: %v", err)
	}
}

// TestPrepareSessionInjectionFailsClosedWithoutState: a handle whose record
// resolves but whose captured subset is missing refuses the spawn instead of
// injecting an empty subset (the silent-fork shape measured in T6). Removing
// the Stat guard in prepareSessionInjection turns this red.
func TestPrepareSessionInjectionFailsClosedWithoutState(t *testing.T) {
	root, _ := policyRoot(t)
	m := newManagedManager(t, root, "proj-1", "inst-1", "fp-1")
	const handle = "ah66666666666666666666666666666666"
	stageSessionRecord(t, m, handle, "native-conv-1")
	if err := m.prepareSessionInjection("cont-12", handle); err == nil {
		t.Fatal("missing captured state accepted, want fail-closed error")
	}
}

// TestFirstTurnPromotesCaptureStillInCurrentSlot pins the real deployment
// shape: the wrapper has finished but no later job has switched current/ yet.
// The output gate must bind and promote that capture, not only an already
// archived job directory. Removing the current-slot branch of jobHasCapture
// turns this red.
func TestFirstTurnPromotesCaptureStillInCurrentSlot(t *testing.T) {
	root, _ := policyRoot(t)
	m := newManagedManager(t, root, "proj-1", "inst-1", "fp-1")
	stageDoneConversation(t, m, "first", "native-conv-1", "proj-1", "inst-1", "fp-1")
	if err := m.prepareSessionInjection("first", ""); err != nil {
		t.Fatalf("prepare: %v", err)
	}
	writeGeminiFile(t, filepath.Join(m.sessionOutDir(), sessionCurrentName), "antigravity-cli/conversations/first.db", "first")
	st, err := m.status("first")
	if err != nil {
		t.Fatal(err)
	}
	h := m.presentConversationID("first", st.State == StateDone, st.ConversationID, false)
	stateDir, err := jobstore.SessionStateDir(m.cfg.StateDir, h)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(stateDir, "antigravity-cli", "conversations", "first.db")); err != nil {
		t.Fatalf("current-slot capture not promoted: %v", err)
	}
}

// TestFirstTurnRepeatedStatusDoesNotRecreateConsumedBinding: once the
// initial capture is promoted, repeated Status reads leave no marker/outbox
// debris. Removing the outbox Stat guard in presentConversationID turns this
// red (the marker would be recreated on every read).
func TestFirstTurnRepeatedStatusDoesNotRecreateConsumedBinding(t *testing.T) {
	root, _ := policyRoot(t)
	m := newManagedManager(t, root, "proj-1", "inst-1", "fp-1")
	stageDoneConversation(t, m, "first", "native-conv-1", "proj-1", "inst-1", "fp-1")
	writeGeminiFile(t, filepath.Join(m.sessionOutDir(), "first"), "antigravity-cli/conversations/first.db", "first")
	for range 3 {
		if _, err := m.Status("first"); err != nil {
			t.Fatalf("Status: %v", err)
		}
	}
	if _, err := os.Stat(sessionOutMarkerPath(m.cfg.StateDir, "first")); !os.IsNotExist(err) {
		t.Fatalf("consumed first-turn marker recreated: %v", err)
	}
	if _, err := os.Stat(filepath.Join(m.sessionOutDir(), "first")); !os.IsNotExist(err) {
		t.Fatalf("consumed first-turn outbox recreated: %v", err)
	}
}

// TestSessionSlotOwnerAndOrphanSweep: switching the fixed slots refuses
// while the previous owner is alive and non-terminal, and the orphan sweep
// never deletes the fixed slot. Removing the owner check turns this red.
func TestSessionSlotOwnerAndOrphanSweep(t *testing.T) {
	root, _ := policyRoot(t)
	m := newManagedManager(t, root, "proj-1", "inst-1", "fp-1")
	if _, err := m.store.Create(jobstore.Meta{ID: "owner-1", PID: os.Getpid(), StartTimeTicks: liveTicks(t), StartedAt: time.Now(), BootID: readBootID()}); err != nil {
		t.Fatalf("create running owner: %v", err)
	}
	if err := m.prepareSessionInjection("owner-1", ""); err != nil {
		t.Fatalf("prepare first: %v", err)
	}
	if err := m.prepareSessionInjection("owner-2", ""); err == nil {
		t.Fatal("slot switched while a live previous job had no terminal record, want refusal")
	}
	stageDoneConversation(t, m, "owner-1", "native-conv-1", "proj-1", "inst-1", "fp-1")
	if err := m.prepareSessionInjection("owner-2", ""); err != nil {
		t.Fatalf("switch after terminal: %v", err)
	}
	m.sweepOrphanOutboxes()
	if _, err := os.Lstat(filepath.Join(m.sessionOutDir(), sessionCurrentName)); err != nil {
		t.Fatalf("orphan sweep removed the fixed slot: %v", err)
	}
}

// TestGCRemovesExpiredHandleStateAndOrphanOutboxes: an expired handle's
// captured subset dies with its record, and outboxes whose jobs are gone are
// swept. Removing the RemoveSessionState call in gcExpiredSessions or the
// sweepOrphanOutboxes call turns this red.
func TestGCRemovesExpiredHandleStateAndOrphanOutboxes(t *testing.T) {
	root, _ := policyRoot(t)
	m := newManagedManager(t, root, "proj-1", "inst-1", "fp-1")
	const handle = "ah55555555555555555555555555555555"
	rec := stageSessionRecord(t, m, handle, "native-conv-1")
	stateDir, err := jobstore.SessionStateDir(m.cfg.StateDir, handle)
	if err != nil {
		t.Fatalf("state dir: %v", err)
	}
	writeGeminiFile(t, stateDir, "antigravity-cli/conversations/conv-1.db", "db")
	// Expire the record now that the state exists.
	rec.ExpiresAt = time.Now().Add(-time.Minute)
	writeSessionRecordT(t, m, rec)
	stageOutbox(t, m, "ghost-job", handle)

	m.gcExpiredSessions()

	if _, err := os.Stat(stateDir); !os.IsNotExist(err) {
		t.Fatalf("expired handle state still present: %v", err)
	}
	if _, err := os.Stat(filepath.Join(m.sessionOutDir(), "ghost-job")); !os.IsNotExist(err) {
		t.Fatalf("orphan outbox still present: %v", err)
	}
}

// TestFirstTurnBindPromotesInitialSubset: a minted first turn binds its job
// to the new handle and promotes that job's capture as the initial subset.
// Removing the bindJobToHandle call in presentConversationID turns this red.
func TestFirstTurnBindPromotesInitialSubset(t *testing.T) {
	root, _ := policyRoot(t)
	m := newManagedManager(t, root, "proj-1", "inst-1", "fp-1")
	stageDoneConversation(t, m, "first", "native-conv-1", "proj-1", "inst-1", "fp-1")
	outbox := filepath.Join(m.sessionOutDir(), "first")
	writeGeminiFile(t, outbox, "antigravity-cli/conversations/first.db", "first")

	st, err := m.status("first")
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	got := m.presentConversationID("first", st.State == StateDone, st.ConversationID, false)
	if !jobstore.ValidSessionHandle(got) {
		t.Fatalf("presentConversationID = %q, want a handle", got)
	}
	stateDir, err := jobstore.SessionStateDir(m.cfg.StateDir, got)
	if err != nil {
		t.Fatalf("state dir: %v", err)
	}
	if _, err := os.Stat(filepath.Join(stateDir, "antigravity-cli", "conversations", "first.db")); err != nil {
		t.Fatalf("first-turn capture not promoted: %v", err)
	}
}

// TestSessionSlotReclaimedAfterOwnerDiedWithoutSentinel pins the restart
// rule: a previous owner whose process is gone (host reboot, service
// restart, kill) must not hold the session slots until JobTTL reaps it.
// The recovery pass records the interruption separately, so switching the
// slots under a dead owner is safe and required; the owner check alone
// (without the processAlive reclaim in switchSessionSlotsLocked) turns this
// red. POSIX only: the dead-process fixture spawns and reaps a helper.
func TestSessionSlotReclaimedAfterOwnerDiedWithoutSentinel(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the dead-process fixture spawns and reaps a POSIX helper")
	}
	root, _ := policyRoot(t)
	m := newManagedManager(t, root, "proj-1", "inst-1", "fp-1")
	cmd := exec.Command("sh", "-c", "exit 0")
	if err := cmd.Start(); err != nil {
		t.Fatalf("spawn helper: %v", err)
	}
	pid := cmd.Process.Pid
	ticks, ok := readStartTimeTicks(pid)
	if !ok {
		t.Fatalf("read start-time ticks for helper pid %d", pid)
	}
	_ = cmd.Wait() // reap: the helper is gone from this boot from here on
	if _, err := m.store.Create(jobstore.Meta{ID: "owner-dead", PID: pid, StartTimeTicks: ticks, StartedAt: time.Now(), BootID: readBootID()}); err != nil {
		t.Fatalf("create dead owner: %v", err)
	}
	if err := m.prepareSessionInjection("owner-dead", ""); err != nil {
		t.Fatalf("prepare under dead owner: %v", err)
	}
	if err := m.prepareSessionInjection("next", ""); err != nil {
		t.Fatalf("slots not reclaimed after the owner died without a sentinel: %v", err)
	}
}
