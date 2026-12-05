//go:build linux || darwin

package manager

import (
	"testing"
	"time"

	"github.com/tphakala/agy-mcp/v2/internal/jobstore"
	"github.com/tphakala/agy-mcp/v2/internal/testutil"
)

// TestStartJobManagedOnlyJobCarriesHandleNotNativeID pins the Go API side of
// the F-09(2) leak: under managed-only, StartJob's returned Job.ConversationID
// for a continuation is the opaque handle the caller sent, never the native id
// the pipeline resolved internally. The idempotent-replay path
// (findIdempotentJob) and Status already return the handle; a StartJob that
// returned req.ConversationID made the same API disagree with itself across
// paths and re-opened the native-id leak on the first caller that skips
// AwaitConversationID. Reverting the policy-shaped return in StartJob turns
// this red (the job then carries the native id "native-conv-1").
func TestStartJobManagedOnlyJobCarriesHandleNotNativeID(t *testing.T) {
	root, _ := policyRoot(t)
	agy := testutil.WriteFakeAgy(t, testutil.FakeAgy{Stdout: "done"})
	m := newManager(t, managerOpts{
		pol:                 managedPol(root),
		projectID:           "p",
		instanceID:          "i",
		snapshotFingerprint: "fp",
		agyPath:             "/usr/bin/agy",
		supervisorExe:       testutil.WriteFakeSupervisor(t, testutil.FakeSupervisor{AgyPath: agy}),
		defaultTimeout:      time.Minute,
		withCacheFile:       true,
	})
	m.cfg.SessionTTL = time.Hour

	stageDoneConversation(t, m, "first", "native-conv-1", "p", "i", "fp")
	first, err := m.Status("first")
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	handle := first.ConversationID
	if !jobstore.ValidSessionHandle(handle) {
		t.Fatalf("first turn minted %q, want a valid handle", handle)
	}
	// Mirror what the real promotion leaves behind: the capture whitelist
	// subset under the handle's state dir (the wrapper wrote the outbox that
	// Status promoted when it minted the handle).
	stateDir, err := jobstore.SessionStateDir(m.cfg.StateDir, handle)
	if err != nil {
		t.Fatal(err)
	}
	writeGeminiFile(t, stateDir, "antigravity-cli/conversations/native-conv-1.db", "conversation store")

	job, err := m.StartJob(StartRequest{Prompt: "continue", Cwd: "/workspace", ConversationID: handle})
	if err != nil {
		t.Fatalf("StartJob: %v", err)
	}
	deferJobDone(t, m, job.ID)
	if job.ConversationID != handle {
		t.Fatalf("StartJob Job.ConversationID = %q, want the opaque handle %q (never the native id)", job.ConversationID, handle)
	}
	meta, err := m.store.Load(job.ID)
	if err != nil {
		t.Fatal(err)
	}
	if meta.ConversationID != "native-conv-1" {
		t.Fatalf("meta must still carry the native id for the worker, got %q", meta.ConversationID)
	}
}
