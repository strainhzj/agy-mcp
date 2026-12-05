//go:build linux || darwin

package manager

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/tphakala/agy-mcp/v2/internal/config"
	"github.com/tphakala/agy-mcp/v2/internal/testutil"
)

// TestStartJobDecisionDecidesReplaysAndPersists drives the real StartJob path
// with the fake agy and fake supervisor: the first run decides and persists
// the audit trail and the decided model in the argv; a retry with the same
// idempotency_key replays the same job without a second decide call (audit
// F-03: the decision must live after the idempotency claim). Red line:
// removing the decideAndCheck call in StartJob turns the model and audit
// assertions red; moving it before the claim turns the replay-count
// assertion red.
func TestStartJobDecisionDecidesReplaysAndPersists(t *testing.T) {
	srv := mcp.NewServer(&mcp.Implementation{Name: "fake-decision-service", Version: "0"}, nil)
	objSchema := json.RawMessage(`{"type": "object"}`)
	decides := 0
	var mu sync.Mutex
	srv.AddTool(&mcp.Tool{Name: "decide", InputSchema: objSchema}, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		mu.Lock()
		decides++
		mu.Unlock()
		return &mcp.CallToolResult{StructuredContent: map[string]any{
			"decision_id": "d_startjob",
			"status":      "recommended",
			"result": map[string]any{
				"status":         "recommended",
				"recommendation": map[string]any{"model_id": "gemini-4-neon-xhigh", "channel": "GEMINI_SUB", "slot": 0},
				"ranking":        []any{map[string]any{"model_id": "gemini-4-neon-xhigh", "channel": "GEMINI_SUB", "score": 0.9}},
			},
			"versions": map[string]any{"policy_id": "agy-model-selection", "policy_hash": "h1", "policy_label": "v1(h1)"},
		}}, nil
	})
	srv.AddTool(&mcp.Tool{Name: "inspect_policy", InputSchema: objSchema}, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{StructuredContent: agyCatalog}, nil
	})
	ts := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(r *http.Request) *mcp.Server { return srv }, nil))
	t.Cleanup(ts.Close)

	agy := testutil.WriteFakeAgy(t, testutil.FakeAgy{Stdout: "done"})
	m := newManager(t, managerOpts{
		agyPath:        agy,
		supervisorExe:  testutil.WriteFakeSupervisor(t, testutil.FakeSupervisor{Out: "done"}),
		defaultTimeout: time.Minute,
		withCacheFile:  true,
		decision: config.DecisionConfig{
			Mode:      config.DecisionModeSuggest,
			OnFailure: config.DecisionOnFailureDegraded,
			Endpoint:  ts.URL,
			PolicyID:  "agy-model-selection",
			Scenario:  "model_selection",
			Task:      "execute",
			Timeout:   2 * time.Second,
		},
	})

	first, err := m.StartJob(StartRequest{Prompt: "review", IdempotencyKey: "replay-dec-1"})
	if err != nil {
		t.Fatalf("StartJob: %v", err)
	}
	deferJobDone(t, m, first.ID)

	second, err := m.StartJob(StartRequest{Prompt: "review", IdempotencyKey: "replay-dec-1"})
	if err != nil {
		t.Fatalf("replaying StartJob: %v", err)
	}
	if second.ID != first.ID {
		t.Fatalf("replay got job %s, want the original %s", second.ID, first.ID)
	}

	mu.Lock()
	got := decides
	mu.Unlock()
	if got != 1 {
		t.Fatalf("decide calls = %d, want exactly 1 (the replay must not re-decide)", got)
	}

	meta, err := m.store.Load(first.ID)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !slices.Contains(meta.Args, "gemini-4-neon-xhigh") {
		t.Errorf("args lack the decided model: %v", meta.Args)
	}
	if meta.Decision == nil || meta.Decision.DecisionID != "d_startjob" || meta.Decision.Model != "gemini-4-neon-xhigh" {
		t.Errorf("meta decision = %+v, want the full audit trail", meta.Decision)
	}
	// The idempotency key hashes the caller-visible model (no DefaultModel was
	// set, so the pre-decision model is empty and omitted from the key); the
	// replay above already proved the stability. The persisted request key
	// must exist for the keyed job.
	if meta.RequestKey == "" {
		t.Error("keyed job persisted no request key")
	}
}
