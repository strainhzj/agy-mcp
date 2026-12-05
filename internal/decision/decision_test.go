package decision

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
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
	decideArgs map[string]any
}

// newTestService starts an in-process MCP service exposing decide and
// inspect_policy and returns a client pointed at it plus the capture.
func newTestService(t *testing.T, decide, inspect mcp.ToolHandler) (*Client, *capture) {
	t.Helper()
	srv := mcp.NewServer(&mcp.Implementation{Name: "fake-decision-service", Version: "0"}, nil)
	caps := &capture{}
	objSchema := json.RawMessage(`{"type": "object"}`)
	if decide != nil {
		srv.AddTool(&mcp.Tool{Name: "decide", InputSchema: objSchema}, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			var m map[string]any
			if len(req.Params.Arguments) > 0 && json.Unmarshal(req.Params.Arguments, &m) == nil {
				caps.decideArgs = m
			}
			return decide(ctx, req)
		})
	}
	if inspect != nil {
		srv.AddTool(&mcp.Tool{Name: "inspect_policy", InputSchema: objSchema}, inspect)
	}
	handler := mcp.NewStreamableHTTPHandler(func(r *http.Request) *mcp.Server { return srv }, nil)
	ts := httptest.NewServer(handler)
	t.Cleanup(ts.Close)
	c := NewClient(ts.URL, "", "model_selection", "agy-model-selection", 2*time.Second)
	return c, caps
}

func TestDecideSelectsRecommendation(t *testing.T) {
	c, caps := newTestService(t,
		func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{StructuredContent: decideAnswer("d_test1", "gemini-4-neon-xhigh", "GEMINI_SUB", []map[string]any{
				{"model_id": "gemini-4-neon-xhigh", "channel": "GEMINI_SUB", "score": 0.9},
			})}, nil
		}, nil)
	out, err := c.Decide(t.Context(), DecisionInput{Task: TaskExecute}, []string{"gemini-4-neon-xhigh", "gemini-4-hydrogen-xhigh"}, "agent-1")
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
	if caps.decideArgs == nil {
		t.Fatal("decide was not called")
	}
	if caps.decideArgs["agent_id"] != "agent-1" || caps.decideArgs["scenario_id"] != "model_selection" || caps.decideArgs["policy_id"] != "agy-model-selection" {
		t.Errorf("decide args = %v, want agent/scenario/policy identity", caps.decideArgs)
	}
}

// The production line this pins: Decide carries the caller's whitelist into
// selectModel, and selectModel falls down the ranking when the recommendation
// sits outside it. Removing the ranking loop in selectModel turns this red.
func TestDecideFiltersRankingByWhitelist(t *testing.T) {
	c, _ := newTestService(t,
		func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{StructuredContent: decideAnswer("d_test2", "glm5.3", "GLM_SUB", []map[string]any{
				{"model_id": "glm5.3", "channel": "GLM_SUB", "score": 0.9},
				{"model_id": "gemini-4-hydrogen-xhigh", "channel": "GEMINI_SUB", "score": 0.8},
			})}, nil
		}, nil)
	out, err := c.Decide(t.Context(), DecisionInput{Task: TaskExecute}, []string{"gemini-4-hydrogen-xhigh"}, "agent-1")
	if err != nil {
		t.Fatalf("Decide: %v", err)
	}
	if out.Model != "gemini-4-hydrogen-xhigh" || out.Channel != "GEMINI_SUB" {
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
	out, err := c.Decide(t.Context(), DecisionInput{Task: TaskExecute}, []string{"gemini-4-neon-xhigh"}, "agent-1")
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
	out, err := c.Decide(t.Context(), DecisionInput{Task: TaskExecute}, nil, "agent-1")
	if err != nil {
		t.Fatalf("Decide: %v", err)
	}
	if out.Model != "glm5.3" {
		t.Errorf("Model = %q, want the recommendation (no whitelist configured)", out.Model)
	}
}

// An empty recommendation model id must read as a malformed answer, never as
// a whitelist mismatch (audit F-09): on a whitelistless server the old
// selectModel admitted the empty id and the manager diagnosed it as a
// whitelist problem. Red line: the empty-id guard in selectModel or the
// empty-recommendation check in Decide.
func TestDecideEmptyRecommendationIsMalformed(t *testing.T) {
	c, _ := newTestService(t,
		func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			answer := decideAnswer("d_test5", "", "", nil)
			return &mcp.CallToolResult{StructuredContent: answer}, nil
		}, nil)
	_, err := c.Decide(t.Context(), DecisionInput{Task: TaskExecute}, nil, "agent-1")
	if de, ok := errors.AsType[*Error](err); !ok || de.Kind != KindMalformed {
		t.Fatalf("Decide error = %v, want KindMalformed", err)
	}
}

// A result without structured content must be a malformed answer, never a
// silently-zero catalog (audit F-05). Red line: the nil check in
// decodeStructured.
func TestInspectPolicyMissingStructuredContent(t *testing.T) {
	c, _ := newTestService(t, nil,
		func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "not structured"}}}, nil
		})
	_, err := c.InspectPolicy(t.Context())
	if de, ok := errors.AsType[*Error](err); !ok || de.Kind != KindMalformed {
		t.Fatalf("InspectPolicy error = %v, want KindMalformed", err)
	}
}

// A catalog payload without a candidates array must be malformed, never an
// empty catalog cached for a TTL (audit F-05).
func TestInspectPolicyMissingCandidates(t *testing.T) {
	c, _ := newTestService(t, nil,
		func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{StructuredContent: map[string]any{
				"policy_id": "agy-model-selection",
				"version":   map[string]any{"revision": 1, "hash": "h1", "label": "v1(h1)"},
			}}, nil
		})
	_, err := c.InspectPolicy(t.Context())
	if de, ok := errors.AsType[*Error](err); !ok || de.Kind != KindMalformed {
		t.Fatalf("InspectPolicy error = %v, want KindMalformed", err)
	}
}

func TestDecideToolRefusal(t *testing.T) {
	c, _ := newTestService(t,
		func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: "missing_policy_id"}}}, nil
		}, nil)
	_, err := c.Decide(t.Context(), DecisionInput{Task: TaskExecute}, nil, "agent-1")
	de, ok := errors.AsType[*Error](err)
	if !ok || de.Kind != KindRefused {
		t.Fatalf("Decide error = %v, want KindRefused", err)
	}
	// The sanitized message stays free of remote detail; the detail keeps the
	// service's own reason for the server log.
	if de.Error() != refusedMsg {
		t.Errorf("sanitized message = %q, want %q", de.Error(), refusedMsg)
	}
	if !strings.Contains(de.Unwrap().Error(), "missing_policy_id") {
		t.Errorf("unwrapped detail = %v, want the service's reason", de.Unwrap())
	}
}

func TestDecideUnreachable(t *testing.T) {
	ts := httptest.NewServer(http.NotFoundHandler())
	ts.Close() // a port nothing answers on
	c := NewClient(ts.URL, "", "model_selection", "agy-model-selection", time.Second)
	_, err := c.Decide(t.Context(), DecisionInput{Task: TaskExecute}, nil, "agent-1")
	de, ok := errors.AsType[*Error](err)
	if !ok || de.Kind != KindUnavailable {
		t.Fatalf("Decide error = %v, want KindUnavailable", err)
	}
	if de.Error() != unavailableMsg {
		t.Errorf("sanitized message = %q, want %q (audit R-05: never the timeout text)", de.Error(), unavailableMsg)
	}
	if strings.Contains(err.Error(), ts.URL) {
		t.Errorf("sanitized message leaked the endpoint: %v", err)
	}
}

// The sanitized failure surface must not leak the endpoint URL even on a
// timeout; the classification must still say timeout. (Red line: kindOf's
// timeout branch.)
func TestDecideTimeoutClassified(t *testing.T) {
	srv := mcp.NewServer(&mcp.Implementation{Name: "slow", Version: "0"}, nil)
	srv.AddTool(&mcp.Tool{Name: "decide", InputSchema: json.RawMessage(`{"type":"object"}`)},
		func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(5 * time.Second):
				return &mcp.CallToolResult{StructuredContent: decideAnswer("d", "m", "c", nil)}, nil
			}
		})
	ts := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(r *http.Request) *mcp.Server { return srv }, nil))
	t.Cleanup(ts.Close)
	c := NewClient(ts.URL, "", "model_selection", "agy-model-selection", 300*time.Millisecond)
	_, err := c.Decide(t.Context(), DecisionInput{Task: TaskExecute}, nil, "agent-1")
	if de, ok := errors.AsType[*Error](err); !ok || de.Kind != KindTimeout {
		t.Fatalf("Decide error = %v, want KindTimeout", err)
	}
	if strings.Contains(err.Error(), ts.URL) {
		t.Errorf("sanitized message leaked the endpoint: %v", err)
	}
}

func TestInspectPolicy(t *testing.T) {
	c, caps := newTestService(t, nil,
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
	cat, err := c.InspectPolicy(t.Context())
	if err != nil {
		t.Fatalf("InspectPolicy: %v", err)
	}
	if cat.PolicyID != "agy-model-selection" || cat.Revision != 1 || cat.Label != "v1(h1)" {
		t.Errorf("catalog identity = %s rev %d label %s", cat.PolicyID, cat.Revision, cat.Label)
	}
	if len(cat.Candidates) != 2 || cat.Candidates[0].ModelID != "gemini-4-neon-xhigh" || cat.Candidates[0].Channel != "GEMINI_SUB" || cat.Candidates[0].BaseScore != 0.92 {
		t.Errorf("candidates = %+v", cat.Candidates)
	}
	_ = caps
}

// The wire decode must tolerate the service's full payload: the observed
// decide answer carries audit, archive and routing material beyond the fields
// this package consumes, and more may come.
func TestDecideToleratesUnknownFields(t *testing.T) {
	answer := decideAnswer("d_test6", "gemini-4-neon-xhigh", "GEMINI_SUB", nil)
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
	out, err := c.Decide(t.Context(), DecisionInput{Task: TaskExecute}, nil, "agent-1")
	if err != nil {
		t.Fatalf("Decide with unknown fields: %v", err)
	}
	if out.Model != "gemini-4-neon-xhigh" {
		t.Errorf("Model = %q", out.Model)
	}
}

func TestSelectModel(t *testing.T) {
	ranking := []wireRank{
		{ModelID: "a", Channel: "CA", Score: 0.9},
		{ModelID: "b", Channel: "CB", Score: 0.8},
	}
	t.Run("recommendation admitted", func(t *testing.T) {
		m, ch := selectModel("a", "CA", ranking, []string{"a"})
		if m != "a" || ch != "CA" {
			t.Errorf("= %q/%q", m, ch)
		}
	})
	t.Run("recommendation outside falls down the ranking", func(t *testing.T) {
		m, ch := selectModel("z", "CZ", ranking, []string{"b"})
		if m != "b" || ch != "CB" {
			t.Errorf("= %q/%q", m, ch)
		}
	})
	t.Run("empty whitelist admits the recommendation", func(t *testing.T) {
		m, _ := selectModel("z", "CZ", ranking, nil)
		if m != "z" {
			t.Errorf("= %q", m)
		}
	})
	t.Run("nothing admitted", func(t *testing.T) {
		m, ch := selectModel("z", "CZ", ranking, []string{"q"})
		if m != "" || ch != "" {
			t.Errorf("= %q/%q, want empty", m, ch)
		}
	})
	t.Run("empty recommendation falls down the ranking", func(t *testing.T) {
		m, ch := selectModel("", "", ranking, nil)
		if m != "a" || ch != "CA" {
			t.Errorf("= %q/%q, want the first ranked candidate", m, ch)
		}
	})
}

// An exhausted reading must serialize the zero remaining, not drop the field
// (audit F-08): with unit set and remaining absent the policy would see a
// malformed observation.
func TestQuotaObservationZeroRemainingSerialized(t *testing.T) {
	b, err := json.Marshal(QuotaObservation{
		Candidate:  Candidate{ModelID: "gemini-4-neon-xhigh", Channel: "GEMINI_SUB"},
		Status:     StatusExhausted,
		Remaining:  0,
		Unit:       "fraction",
		ObservedAt: 1,
		Source:     SourceRequest,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"remaining":0`) {
		t.Errorf("wire = %s, want the exhausted zero serialized", b)
	}
}

// The token from the token file rides as a bearer header on every call, and
// a rotation is picked up by the next call (per-call read). Red line: the
// authTransport header injection in NewClient's client setup.
func TestAuthTransportSendsAndRotatesToken(t *testing.T) {
	var got atomic.Value // string
	srv := mcp.NewServer(&mcp.Implementation{Name: "fake", Version: "0"}, nil)
	srv.AddTool(&mcp.Tool{Name: "decide", InputSchema: json.RawMessage(`{"type":"object"}`)},
		func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{StructuredContent: decideAnswer("d_tok", "m", "c", nil)}, nil
		})
	base := mcp.NewStreamableHTTPHandler(func(r *http.Request) *mcp.Server { return srv }, nil)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.Store(r.Header.Get("Authorization"))
		base.ServeHTTP(w, r)
	}))
	t.Cleanup(ts.Close)
	tokenFile := t.TempDir() + "/token"
	if err := writeFile(tokenFile, strings.Repeat("t0k3n-", 8)); err != nil { // 48 bytes
		t.Fatal(err)
	}
	c := NewClient(ts.URL, tokenFile, "model_selection", "agy-model-selection", 2*time.Second)
	if _, err := c.Decide(t.Context(), DecisionInput{Task: TaskExecute}, nil, "agent-1"); err != nil {
		t.Fatalf("Decide: %v", err)
	}
	if h, _ := got.Load().(string); h != "Bearer "+strings.Repeat("t0k3n-", 8) {
		t.Fatalf("Authorization = %q, want the rotated file's token", h)
	}
	// A malformed token file fails the call as KindToken.
	if err := writeFile(tokenFile, "short"); err != nil {
		t.Fatal(err)
	}
	_, err := c.Decide(t.Context(), DecisionInput{Task: TaskExecute}, nil, "agent-1")
	if de, ok := errors.AsType[*Error](err); !ok || de.Kind != KindToken {
		t.Fatalf("Decide error = %v, want KindToken", err)
	}
}

func writeFile(path, content string) error {
	return os.WriteFile(path, []byte(content), 0o600)
}

// A redirect must never be followed, so the bearer token cannot leak to a
// redirected host (audit F-01). Red line: CheckRedirect in NewClient (or a
// transport that re-attaches the header after a redirect).
func TestRedirectNotFollowed(t *testing.T) {
	var evilHits atomic.Int32
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		evilHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(evil.Close)
	luring := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, evil.URL+"/steal", http.StatusFound)
	}))
	t.Cleanup(luring.Close)

	tokenFile := t.TempDir() + "/token"
	if err := writeFile(tokenFile, strings.Repeat("t0k3n-", 8)); err != nil {
		t.Fatal(err)
	}
	c := NewClient(luring.URL, tokenFile, "model_selection", "agy-model-selection", 2*time.Second)
	_, err := c.Decide(t.Context(), DecisionInput{Task: TaskExecute}, nil, "agent-1")
	if err == nil {
		t.Fatal("Decide against a redirecting endpoint succeeded, want an error")
	}
	if n := evilHits.Load(); n != 0 {
		t.Fatalf("redirect target was hit %d time(s); the token-bearing client followed a redirect", n)
	}
}

// A CallTool-stage failure (initialize succeeds, the decide call fails at
// the transport layer) must classify as unavailable with the unavailable
// message, never the timeout text. Red line for audit R-05: the previous
// build passed timeoutMsg as classify's fallback here, and no test exercised
// this stage, so the wrong message shipped green.
func TestDecideCallToolFailureClassified(t *testing.T) {
	sdkHandler := mcp.NewStreamableHTTPHandler(func(r *http.Request) *mcp.Server {
		srv := mcp.NewServer(&mcp.Implementation{Name: "fake", Version: "0"}, nil)
		srv.AddTool(&mcp.Tool{Name: "decide", InputSchema: json.RawMessage(`{"type":"object"}`)},
			func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				return &mcp.CallToolResult{StructuredContent: decideAnswer("d_call", "m", "c", nil)}, nil
			})
		return srv
	}, nil)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		var probe struct {
			Method string `json:"method"`
		}
		_ = json.Unmarshal(body, &probe)
		if r.Method == http.MethodPost && probe.Method == "tools/call" {
			// The initialize handshake succeeds through the real SDK path;
			// only the decide call dies at the transport layer.
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		sdkHandler.ServeHTTP(w, r)
	}))
	t.Cleanup(ts.Close)

	c := NewClient(ts.URL, "", "model_selection", "agy-model-selection", 5*time.Second)
	_, err := c.Decide(t.Context(), DecisionInput{Task: TaskExecute}, nil, "agent-1")
	de, ok := errors.AsType[*Error](err)
	if !ok || de.Kind != KindUnavailable {
		t.Fatalf("Decide error = %v, want KindUnavailable", err)
	}
	if de.Error() != unavailableMsg {
		t.Errorf("sanitized message = %q, want %q (audit R-05: never the timeout text)", de.Error(), unavailableMsg)
	}
	if strings.Contains(err.Error(), ts.URL) {
		t.Errorf("sanitized message leaked the endpoint: %v", err)
	}
}
