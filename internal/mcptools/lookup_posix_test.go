//go:build linux || darwin

package mcptools

import (
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/tphakala/agy-mcp/v2/internal/manager"
	"github.com/tphakala/agy-mcp/v2/internal/testutil"
)

// TestLookupByKeyRoundTripRealRun pins POS-1 and NEG-1/NEG-4 against a real
// (fake-agy) run: agy_run with an idempotency_key creates the job, the same
// key finds it again while it is running and again once it is done, with the
// same job_id throughout; an unknown key creates nothing; and the done job's
// count and state do not move under repeated lookups. Removing the key match
// in LookupForKey (or the handler's wiring) turns this red.
func TestLookupByKeyRoundTripRealRun(t *testing.T) {
	mgr, stateDir := newTestManager(t, testutil.FakeAgy{Stdout: "REVIEW OK", Exit: 0})
	cs := connect(t, mgr, nil)

	runRes, err := cs.CallTool(t.Context(), &mcp.CallToolParams{
		Name: toolAgyRun,
		Arguments: map[string]any{
			"prompt":          "review this",
			"idempotency_key": "rt-key-1",
		},
	})
	if err != nil || runRes.IsError {
		t.Fatalf("agy_run: err=%v res=%+v", err, runRes)
	}
	run := structMap(t, runRes.StructuredContent)
	jobID, _ := run["job_id"].(string)
	if jobID == "" {
		t.Fatalf("agy_run returned no job_id: %v", run)
	}

	// While the job is running: found, same id, live state.
	payload, res := callLookup(t, cs, "rt-key-1")
	if res.IsError {
		t.Fatalf("lookup while running answered a tool error: %+v", res)
	}
	if payload["found"] != true || payload["job_id"] != jobID {
		t.Fatalf("running lookup = %v, want found=true with job_id %s", payload, jobID)
	}
	if state, _ := payload["state"].(string); state != manager.StateRunning && state != manager.StateDone {
		t.Fatalf("running lookup state = %v, want running (or done if it finished)", payload["state"])
	}

	// Terminal: found, same id, done, with the result text.
	waitForDone(t, mgr, jobID, "REVIEW OK", 10*time.Second)
	payload, res = callLookup(t, cs, "rt-key-1")
	if res.IsError {
		t.Fatalf("terminal lookup answered a tool error: %+v", res)
	}
	if payload["found"] != true || payload["job_id"] != jobID || payload["state"] != manager.StateDone {
		t.Fatalf("terminal lookup = %v, want found=true, %s, done", payload, jobID)
	}
	if payload["result"] != "REVIEW OK" {
		t.Fatalf("terminal lookup result = %v, want REVIEW OK", payload["result"])
	}
	if partial, ok := payload["partial"].(bool); ok && partial {
		t.Fatalf("terminal lookup marked a clean result partial: %v", payload)
	}

	// NEG-4: repeated lookups leave the count and the answer unchanged, and
	// still never record the collected marker.
	before := countJobs(t, stateDir)
	for range 3 {
		payload, res = callLookup(t, cs, "rt-key-1")
		if res.IsError || payload["state"] != manager.StateDone {
			t.Fatalf("repeat lookup drifted: isError=%v payload=%v", res.IsError, payload)
		}
	}
	if got := countJobs(t, stateDir); got != before {
		t.Fatalf("repeated lookups changed the job count: %d before, %d after", before, got)
	}
	if mgr.Collected(jobID) {
		t.Fatal("lookup recorded the collected marker")
	}

	// NEG-1: an unknown key answers found=false and creates no job.
	payload, res = callLookup(t, cs, "rt-unknown-key")
	if res.IsError {
		t.Fatalf("unknown key answered a tool error: %+v", res)
	}
	if payload["found"] != false || len(payload) != 1 {
		t.Fatalf("unknown key = %v, want exactly {found: false}", payload)
	}
	if got := countJobs(t, stateDir); got != before {
		t.Fatalf("unknown-key lookup created a job: %d before, %d after", before, got)
	}
}
