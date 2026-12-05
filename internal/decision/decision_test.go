package decision

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// decideAnswer is the structured shape the service returned against policy
// subscription-first v5 (observed 2026-12-05), reduced to the fields this
// package consumes plus the audit fields it must tolerate.
func decideAnswer(decisionID, recommendedModel, recommendedChannel string, ranking []map[string]any) map[string]any {
	return map[string]any{
		"decision_id": decisionID,
		"scenario":    "model_selection",
		"agent_id":    "test-agent",
		"status":      "recommended",
		"result": map[string]any{
			"status": "recommended",
			"recommendation": map[string]any{
				"model_id": recommendedModel,
				"channel":  recommendedChannel,
				"slot":     3,
			},
			"ranking": ranking,
			"candidates": []any{
				map[string]any{"slot": 0, "model_id": recommendedModel, "channel": recommendedChannel, "eligible": true, "rank": 0},
			},
		},
		"versions": map[string]any{
			"policy_id":    "agy-model-selection",
			"policy_hash":  "abc123",
			"policy_label": "v1(abc123)",
		},
		"decided_at": "2026-12-05T11:26:37.626Z",
		"archive":    map[string]any{"saved": true, "artifact_path": "/var/lib/decision-service/decisions/x.json"},
		"audit":      map[string]any{"status": "queued"},
		"markers":    []any{"quota_unknown"},
	}
}

// capture records the arguments a call carried, so tests can assert the
// input mapping, not just the outcome.
type capture struct {
	decideArgs   map[string]any
	inspectCount int
}

// newTestService starts an in-process MCP service exposing decide and
// inspect_policy and returns a client pointed at it plus the capture.
func newTestService(t *testing.T, decide, inspect mcp.ToolHandler) (*Client, *capture) {
	t.Helper()
	srv := mcp.NewServer(&mcp.Implementation{Name: "fake-decision-service", Version: "0"}, nil)
	cap := &capture{}
	objSchema := json.RawMessage(`{"type": "object"}`)
	if decide != nil {
		srv.AddTool(&mcp.Tool{Name: "decide", InputSchema: objSchema}, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			var m map[string]any
			if len(req.Params.Arguments) > 0 && json.Unmarshal(req.Params.Arguments, &m) == nil {
				cap.decideArgs = m
			}
			return decide(ctx, req)
		})
	}
	if inspect != nil {
		srv.AddTool(&mcp.Tool{Name: "inspect_policy", InputSchema: objSchema}, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			cap.inspectCount++
			return inspect(ctx, req)
		})
	}
	handler := mcp.NewStreamableHTTPHandler(func(r *http.Request) *mcp.Server { return srv }, nil)
	ts := httptest.NewServer(handler)
	t.Cleanup(ts.Close)
	c := NewClient(ts.URL, "", "model_selection", "agy-model-selection", 2*time.Second)
	return c, cap
}

func TestDecideSelectsRecommendation(t *testing.T) {
	c, cap := newTestService(t,
		func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{StructuredContent: decideAnswer("d_test1", "gemini-4-neon-xhigh", "GEMINI_SUB", []map[string]any{
				{"model_id": "gemini-4-neon-xhigh", "channel": "GEMINI_SUB", "score": 0.9},
			})}, nil
		}, nil)
	out, err := c.Decide(context.Background(), DecisionInput{Task: TaskExecute}, []string{"gemini-4-neon-xhigh", "gemini-4-hydrogen"}, "agent-1")
	if err != nil {
		t.Fatalf("Decide: %v", err)
	}
	if out.Model != "gemini-4-neon-xhigh" || out.Channel != "GEMINI_SUB" {
		t.Errorf("Model/Channel = %q/%q, want the recommendation", out.Model, out.Channel)
	}
	if out.DecisionID != "d_test1" || out.PolicyID != "agy-model-selection" || out.PolicyLabel != "v1(abc123)" {
		t.Errorf("audit fields = %q/%q/%q, want decision id and policy identity", out.DecisionID, out.PolicyID, out.PolicyLabel)
	}
	if out.Recommended != "gemini-4-neon-xhigh" {
		t.Errorf("Recommended = %q", out.Recommended)
	}
	if cap.decideArgs == nil {
		t.Fatal("decide was not called")
	}
	if cap.decideArgs["agent_id"] != "agent-1" || cap.decideArgs["scenario_id"] != "model_selection" || cap.decideArgs["policy_id"] != "agy-model-selection" {
		t.Errorf("decide args = %v, want agent/scenario/policy identity", cap.decideArgs)
	}
}

// The production line this pins: Decide carries the caller's whitelist into
// Select, and Select falls down the ranking when the recommendation sits
// outside it. Removing the ranking loop in Select turns this red.
func TestDecideFiltersRankingByWhitelist(t *testing.T) {
	c, _ := newTestService(t,
		func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{StructuredContent: decideAnswer("d_test2", "glm5.3", "GLM_SUB", []map[string]any{
				{"model_id": "glm5.3", "channel": "GLM_SUB", "score": 0.9},
				{"model_id": "gemini-4-hydrogen", "channel": "GEMINI_SUB", "score": 0.8},
			})}, nil
		}, nil)
	out, err := c.Decide(context.Background(), DecisionInput{Task: TaskExecute}, []string{"gemini-4-hydrogen"}, "agent-1")
	if err != nil {
		t.Fatalf("Decide: %v", err)
	}
	if out.Model != "gemini-4-hydrogen" || out.Channel != "GEMINI_SUB" {
		t.Errorf("Model/Channel = %q/%q, want the first whitelisted rank", out.Model, out.Channel)
	}
	if out.Recommended != "glm5.3" {
		t.Errorf("Recommended = %q, want the unfiltered pick preserved for the audit", out.Recommended)
	}
}

func TestDecideEverythingOutsideWhitelist(t *testing.T) {
	c, _ := newTestService(t,
		func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{StructuredContent: decideAnswer("d_test3", "glm5.3", "GLM_SUB", []map[string]any{
				{"model_id": "glm5.3", "channel": "GLM_SUB", "score": 0.9},
			})}, nil
		}, nil)
	out, err := c.Decide(context.Background(), DecisionInput{Task: TaskExecute}, []string{"gemini-4-neon-xhigh"}, "agent-1")
	if err != nil {
		t.Fatalf("Decide: %v", err)
	}
	if out.Model != "" || out.Channel != "" {
		t.Errorf("Model/Channel = %q/%q, want empty (caller classifies)", out.Model, out.Channel)
	}
	if out.Recommended != "glm5.3" {
		t.Errorf("Recommended = %q", out.Recommended)
	}
}

func TestDecideEmptyWhitelistAdmitsAll(t *testing.T) {
	c, _ := newTestService(t,
		func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{StructuredContent: decideAnswer("d_test4", "glm5.3", "GLM_SUB", []map[string]any{
				{"model_id": "glm5.3", "channel": "GLM_SUB", "score": 0.9},
			})}, nil
		}, nil)
	out, err := c.Decide(context.Background(), DecisionInput{Task: TaskExecute}, nil, "agent-1")
	if err != nil {
		t.Fatalf("Decide: %v", err)
	}
	if out.Model != "glm5.3" {
		t.Errorf("Model = %q, want the recommendation (no whitelist configured)", out.Model)
	}
}

func TestDecideToolRefusal(t *testing.T) {
	c, _ := newTestService(t,
		func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: "missing_policy_id"}}}, nil
		}, nil)
	_, err := c.Decide(context.Background(), DecisionInput{Task: TaskExecute}, nil, "agent-1")
	if err == nil || !strings.Contains(err.Error(), "refused") || !strings.Contains(err.Error(), "missing_policy_id") {
		t.Fatalf("Decide error = %v, want a refusal naming the service's reason", err)
	}
}

func TestDecideUnreachable(t *testing.T) {
	ts := httptest.NewServer(http.NotFoundHandler())
	ts.Close() // a port nothing answers on
	c := NewClient(ts.URL, "", "model_selection", "agy-model-selection", time.Second)
	_, err := c.Decide(context.Background(), DecisionInput{Task: TaskExecute}, nil, "agent-1")
	if err == nil || !strings.Contains(err.Error(), "decision-service") {
		t.Fatalf("Decide error = %v, want a decision-service transport error", err)
	}
}

func TestInspectPolicy(t *testing.T) {
	c, cap := newTestService(t, nil,
		func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{StructuredContent: map[string]any{
				"policy_id": "agy-model-selection",
				"version":   map[string]any{"revision": 1, "hash": "h1", "label": "v1(h1)"},
				"candidates": []any{
					map[string]any{"model_id": "gemini-4-neon-xhigh", "channel": "GEMINI_SUB", "status": "enabled", "tasks": []any{"execute"}, "base_score": 0.92},
					map[string]any{"model_id": "glm5.3", "channel": "GLM_SUB", "status": "disabled", "tasks": []any{"plan"}, "base_score": 0.5},
				},
				"capacity": 8, "channels": []any{"GEMINI_SUB"},
			}}, nil
		})
	cat, err := c.InspectPolicy(context.Background())
	if err != nil {
		t.Fatalf("InspectPolicy: %v", err)
	}
	if cat.PolicyID != "agy-model-selection" || cat.Revision != 1 || cat.Label != "v1(h1)" {
		t.Errorf("catalog identity = %s rev %d label %s", cat.PolicyID, cat.Revision, cat.Label)
	}
	if len(cat.Candidates) != 2 || cat.Candidates[0].ModelID != "gemini-4-neon-xhigh" || cat.Candidates[0].Channel != "GEMINI_SUB" || cat.Candidates[0].BaseScore != 0.92 {
		t.Errorf("candidates = %+v", cat.Candidates)
	}
	if cap.inspectCount != 1 {
		t.Errorf("inspect_policy called %d times", cap.inspectCount)
	}
}

// The wire decode must tolerate the service's full payload: the observed
// decide answer carries audit, archive and routing material beyond the fields
// this package consumes, and more may come.
func TestDecideToleratesUnknownFields(t *testing.T) {
	answer := decideAnswer("d_test5", "gemini-4-neon-xhigh", "GEMINI_SUB", nil)
	answer["future_section"] = map[string]any{"anything": true}
	b, err := json.Marshal(answer)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	c, _ := newTestService(t,
		func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{StructuredContent: m}, nil
		}, nil)
	out, err := c.Decide(context.Background(), DecisionInput{Task: TaskExecute}, nil, "agent-1")
	if err != nil {
		t.Fatalf("Decide with unknown fields: %v", err)
	}
	if out.Model != "gemini-4-neon-xhigh" {
		t.Errorf("Model = %q", out.Model)
	}
}

func TestSelect(t *testing.T) {
	ranking := []wireRank{
		{ModelID: "a", Channel: "CA", Score: 0.9},
		{ModelID: "b", Channel: "CB", Score: 0.8},
	}
	t.Run("recommendation admitted", func(t *testing.T) {
		m, ch := Select("a", "CA", ranking, []string{"a"})
		if m != "a" || ch != "CA" {
			t.Errorf("= %q/%q", m, ch)
		}
	})
	t.Run("recommendation outside falls down the ranking", func(t *testing.T) {
		m, ch := Select("z", "CZ", ranking, []string{"b"})
		if m != "b" || ch != "CB" {
			t.Errorf("= %q/%q", m, ch)
		}
	})
	t.Run("empty whitelist admits the recommendation", func(t *testing.T) {
		m, _ := Select("z", "CZ", ranking, nil)
		if m != "z" {
			t.Errorf("= %q", m)
		}
	})
	t.Run("nothing admitted", func(t *testing.T) {
		m, ch := Select("z", "CZ", ranking, []string{"q"})
		if m != "" || ch != "" {
			t.Errorf("= %q/%q, want empty", m, ch)
		}
	})
}
