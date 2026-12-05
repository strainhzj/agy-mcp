package manager

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/tphakala/agy-mcp/v2/internal/config"
	"github.com/tphakala/agy-mcp/v2/internal/jobstore"
	"github.com/tphakala/agy-mcp/v2/internal/policy"
)

// agyCatalog is the inspect_policy answer of the agy-dedicated policy the
// deployment runs: candidates keyed by agy model ids (see
// plans/model-decision-routing-plan.md for why the catalog must share agy's
// model namespace).
var agyCatalog = map[string]any{
	"policy_id": "agy-model-selection",
	"version":   map[string]any{"revision": 1, "hash": "h1", "label": "v1(h1)"},
	"candidates": []any{
		map[string]any{"model_id": "gemini-4-neon-xhigh", "channel": "GEMINI_SUB", "status": "enabled", "tasks": []any{"plan", "review_code", "review_plan", "execute", "investigate"}, "base_score": 0.92},
		map[string]any{"model_id": "gemini-4-hydrogen", "channel": "GEMINI_SUB", "status": "enabled", "tasks": []any{"plan", "review_code", "review_plan", "execute", "investigate"}, "base_score": 0.90},
	},
	"capacity": 8, "channels": []any{"GEMINI_SUB"},
}

func catalogHandler(t *testing.T) mcp.ToolHandler {
	t.Helper()
	return func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{StructuredContent: agyCatalog}, nil
	}
}

func decideAnswer(model, channel string, ranking []map[string]any) map[string]any {
	if ranking == nil {
		ranking = []map[string]any{{"model_id": model, "channel": channel, "score": 0.9}}
	}
	return map[string]any{
		"decision_id": "d_mgr_test",
		"status":      "recommended",
		"result": map[string]any{
			"status":         "recommended",
			"recommendation": map[string]any{"model_id": model, "channel": channel, "slot": 0},
			"ranking":        ranking,
		},
		"versions": map[string]any{"policy_id": "agy-model-selection", "policy_hash": "h1", "policy_label": "v1(h1)"},
	}
}

// newDecisionManager starts a fake decision-service (decide + inspect_policy)
// and a manager whose routing points at it. It returns the manager, the last
// decide arguments, and the service URL (pass it as endpoint "" to build the
// manager against a dead endpoint).
func newDecisionManager(t *testing.T, mode, onFailure, defaultModel string, allowed []string, decide mcp.ToolHandler) (*Manager, *map[string]any, string) {
	t.Helper()
	srv := mcp.NewServer(&mcp.Implementation{Name: "fake-decision-service", Version: "0"}, nil)
	objSchema := json.RawMessage(`{"type": "object"}`)
	captured := map[string]any{}
	if decide != nil {
		srv.AddTool(&mcp.Tool{Name: "decide", InputSchema: objSchema}, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			var m map[string]any
			if len(req.Params.Arguments) > 0 && json.Unmarshal(req.Params.Arguments, &m) == nil {
				captured = m
			}
			return decide(ctx, req)
		})
	}
	srv.AddTool(&mcp.Tool{Name: "inspect_policy", InputSchema: objSchema}, catalogHandler(t))
	ts := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(r *http.Request) *mcp.Server { return srv }, nil))
	t.Cleanup(ts.Close)
	endpoint := ts.URL
	if onFailure == "" {
		onFailure = config.DecisionOnFailureDegraded
	}
	m := New(config.Config{
		StateDir:       t.TempDir(),
		MaxConcurrency: 4,
		DefaultModel:   defaultModel,
		Policy:         policy.Policy{AllowedModels: allowed},
		Decision: config.DecisionConfig{
			Mode:      mode,
			OnFailure: onFailure,
			Endpoint:  endpoint,
			PolicyID:  "agy-model-selection",
			Scenario:  "model_selection",
			Task:      "execute",
			Timeout:   2 * time.Second,
		},
	})
	return m, &captured, endpoint
}

func deadEndpoint() string {
	ts := httptest.NewServer(http.NotFoundHandler())
	ts.Close()
	return ts.URL
}

// seedQuota injects a gemini-family quota snapshot so decide inputs carry
// quota materials (the probe itself is never started on this path).
func seedQuota(m *Manager, remaining float64, exhausted bool) {
	now := m.now()
	frac := remaining
	if exhausted {
		frac = 0
	}
	reset := now.Add(time.Hour)
	m.quota.snap = QuotaSnapshot{
		CheckedAt: now,
		Groups: []QuotaGroup{{
			Name:        "Gemini pool",
			Description: "the gemini quota group",
			Buckets: []QuotaBucket{{
				ID: "b5h", Name: "5h window", Window: "5h",
				RemainingFraction: frac, ResetTime: reset,
			}},
		}},
	}
}

// T1 (red line: the applyModelDecision call in normalizeRequest): suggest
// mode decides an omitted model, records the audit trail, and pins keyModel
// to the caller-visible model that preceded the decision.
func TestNormalizeSuggestDecidesOmittedModel(t *testing.T) {
	m, _, _ := newDecisionManager(t, config.DecisionModeSuggest, config.DecisionOnFailureDegraded, "gemini-4-hydrogen", nil,
		func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{StructuredContent: decideAnswer("gemini-4-neon-xhigh", "GEMINI_SUB", nil)}, nil
		})
	req, err := m.normalizeRequest(StartRequest{Prompt: "review", Cwd: t.TempDir()})
	if err != nil {
		t.Fatalf("normalizeRequest: %v", err)
	}
	if req.Model != "gemini-4-neon-xhigh" {
		t.Fatalf("Model = %q, want the decided model", req.Model)
	}
	if req.decision == nil || req.decision.DecisionID != "d_mgr_test" || req.decision.Model != "gemini-4-neon-xhigh" || req.decision.Channel != "GEMINI_SUB" {
		t.Fatalf("decision record = %+v, want the full audit trail", req.decision)
	}
	if req.decision.Degraded != "" {
		t.Fatalf("Degraded = %q on a used decision", req.decision.Degraded)
	}
	// keyModel keeps the pre-decision caller-visible model (the DefaultModel
	// fallback), so an idempotency retry re-keys identically even if the
	// service now recommends the other catalog entry.
	if req.keyModel == nil || *req.keyModel != "gemini-4-hydrogen" {
		t.Fatalf("keyModel = %v, want the pre-decision default", req.keyModel)
	}
}

// T2: suggest mode keeps a caller-pinned model and records why nothing was
// consulted.
func TestNormalizeSuggestKeepsExplicitModel(t *testing.T) {
	m, _, _ := newDecisionManager(t, config.DecisionModeSuggest, config.DecisionOnFailureDegraded, "", nil,
		func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			t.Error("decide must not be called for a caller-pinned model in suggest mode")
			return &mcp.CallToolResult{StructuredContent: decideAnswer("gemini-4-neon-xhigh", "GEMINI_SUB", nil)}, nil
		})
	req, err := m.normalizeRequest(StartRequest{Prompt: "review", Cwd: t.TempDir(), Model: "gemini-3.1-pro-high"})
	if err != nil {
		t.Fatalf("normalizeRequest: %v", err)
	}
	if req.Model != "gemini-3.1-pro-high" {
		t.Fatalf("Model = %q, want the caller's model", req.Model)
	}
	if req.decision == nil || req.decision.Degraded != decisionSkippedExplicit {
		t.Fatalf("decision record = %+v, want the skipped-explicit reason", req.decision)
	}
}

// T9: enforce mode runs the decision even for a caller-pinned model.
func TestNormalizeEnforceOverridesExplicitModel(t *testing.T) {
	m, captured, _ := newDecisionManager(t, config.DecisionModeEnforce, config.DecisionOnFailureDegraded, "", nil,
		func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{StructuredContent: decideAnswer("gemini-4-neon-xhigh", "GEMINI_SUB", nil)}, nil
		})
	req, err := m.normalizeRequest(StartRequest{Prompt: "review", Cwd: t.TempDir(), Model: "gemini-3.1-pro-high"})
	if err != nil {
		t.Fatalf("normalizeRequest: %v", err)
	}
	if req.Model != "gemini-4-neon-xhigh" {
		t.Fatalf("Model = %q, want the decided model", req.Model)
	}
	if req.keyModel == nil || *req.keyModel != "gemini-3.1-pro-high" {
		t.Fatalf("keyModel = %v, want the caller's model (identity unchanged by the decision)", req.keyModel)
	}
	in := (*captured)["input"].(map[string]any)
	prefs := in["preferences"].(map[string]any)
	order := prefs["model_order"].([]any)
	if len(order) != 1 || order[0] != "gemini-3.1-pro-high" {
		t.Fatalf("model_order = %v, want the caller's model as first preference", order)
	}
}

// T4a: the whitelist overrides the recommendation with the first ranked model
// it admits, preserving the unfiltered pick in the record.
func TestNormalizeWhitelistOverridesRecommendation(t *testing.T) {
	m, _, _ := newDecisionManager(t, config.DecisionModeSuggest, config.DecisionOnFailureDegraded, "", []string{"gemini-4-hydrogen"},
		func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{StructuredContent: decideAnswer("glm5.3", "GLM_SUB", []map[string]any{
				{"model_id": "glm5.3", "channel": "GLM_SUB", "score": 0.9},
				{"model_id": "gemini-4-hydrogen", "channel": "GEMINI_SUB", "score": 0.8},
			})}, nil
		})
	req, err := m.normalizeRequest(StartRequest{Prompt: "review", Cwd: t.TempDir()})
	if err != nil {
		t.Fatalf("normalizeRequest: %v", err)
	}
	if req.Model != "gemini-4-hydrogen" {
		t.Fatalf("Model = %q, want the whitelisted rank", req.Model)
	}
	if req.decision.Recommended != "glm5.3" || req.decision.Model != "gemini-4-hydrogen" {
		t.Fatalf("decision record = %+v, want recommended vs selected preserved", req.decision)
	}
}

// T4b: nothing ranked inside the whitelist degrades to the pre-decision
// model (the DefaultModel fallback here) with the reason recorded.
func TestNormalizeNoWhitelistedRecommendationDegrades(t *testing.T) {
	m, _, _ := newDecisionManager(t, config.DecisionModeSuggest, config.DecisionOnFailureDegraded, "gemini-4-hydrogen", []string{"gemini-4-neon-xhigh", "gemini-4-hydrogen"},
		func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{StructuredContent: decideAnswer("glm5.3", "GLM_SUB", nil)}, nil
		})
	req, err := m.normalizeRequest(StartRequest{Prompt: "review", Cwd: t.TempDir()})
	if err != nil {
		t.Fatalf("normalizeRequest: %v", err)
	}
	if req.Model != "gemini-4-hydrogen" {
		t.Fatalf("Model = %q, want the pre-decision default", req.Model)
	}
	if req.decision == nil || !strings.Contains(req.decision.Degraded, "whitelist") {
		t.Fatalf("decision record = %+v, want the whitelist degrade reason", req.decision)
	}
}

// T5a: an unreachable service degrades to the pre-decision model.
func TestNormalizeUnreachableServiceDegrades(t *testing.T) {
	m := New(config.Config{
		StateDir: t.TempDir(), MaxConcurrency: 4, DefaultModel: "gemini-4-hydrogen",
		Decision: config.DecisionConfig{
			Mode: config.DecisionModeSuggest, OnFailure: config.DecisionOnFailureDegraded,
			Endpoint: deadEndpoint(), PolicyID: "agy-model-selection",
			Scenario: "model_selection", Task: "execute", Timeout: time.Second,
		},
	})
	req, err := m.normalizeRequest(StartRequest{Prompt: "review", Cwd: t.TempDir()})
	if err != nil {
		t.Fatalf("normalizeRequest: %v", err)
	}
	if req.Model != "gemini-4-hydrogen" {
		t.Fatalf("Model = %q, want the DefaultModel fallback", req.Model)
	}
	if req.decision == nil || !strings.Contains(req.decision.Degraded, "decide failed") {
		t.Fatalf("decision record = %+v, want the transport failure reason", req.decision)
	}
}

// T5b: the same failure under refuse semantics fails the start.
func TestNormalizeUnreachableServiceRefuses(t *testing.T) {
	m := New(config.Config{
		StateDir: t.TempDir(), MaxConcurrency: 4,
		Decision: config.DecisionConfig{
			Mode: config.DecisionModeSuggest, OnFailure: config.DecisionOnFailureRefuse,
			Endpoint: deadEndpoint(), PolicyID: "agy-model-selection",
			Scenario: "model_selection", Task: "execute", Timeout: time.Second,
		},
	})
	if _, err := m.normalizeRequest(StartRequest{Prompt: "review", Cwd: t.TempDir()}); err == nil {
		t.Fatal("normalizeRequest succeeded, want a refusal")
	}
}

// T6: the decide input carries the task, the whitelist-projected restriction
// and fresh quota materials for the candidates the quota probe can vouch for.
func TestNormalizeDecideInputMapping(t *testing.T) {
	m, captured, _ := newDecisionManager(t, config.DecisionModeSuggest, config.DecisionOnFailureDegraded, "", []string{"gemini-4-neon-xhigh", "gemini-4-hydrogen"},
		func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{StructuredContent: decideAnswer("gemini-4-neon-xhigh", "GEMINI_SUB", nil)}, nil
		})
	seedQuota(m, 0.12, false)
	if _, err := m.normalizeRequest(StartRequest{Prompt: "review", Cwd: t.TempDir()}); err != nil {
		t.Fatalf("normalizeRequest: %v", err)
	}
	in := (*captured)["input"].(map[string]any)
	if in["task"] != "execute" {
		t.Errorf("task = %v", in["task"])
	}
	restrict := in["restrict_to"].([]any)
	if len(restrict) != 2 {
		t.Fatalf("restrict_to = %v, want the two whitelisted catalog candidates", restrict)
	}
	first := restrict[0].(map[string]any)
	if first["model_id"] != "gemini-4-neon-xhigh" || first["channel"] != "GEMINI_SUB" {
		t.Errorf("restrict_to[0] = %v", first)
	}
	obs := in["quota_observations"].([]any)
	if len(obs) != 2 {
		t.Fatalf("quota_observations = %v, want one per mappable candidate", obs)
	}
	o := obs[0].(map[string]any)
	cand := o["candidate"].(map[string]any)
	if cand["model_id"] != "gemini-4-neon-xhigh" || o["status"] != "available" || o["remaining"] != 0.12 || o["source"] != "request" {
		t.Errorf("observation = %v, want the seeded gemini reading", o)
	}
}

// T6b: an exhausted group reads as exhausted, not available.
func TestNormalizeDecideInputQuotaExhausted(t *testing.T) {
	m, captured, _ := newDecisionManager(t, config.DecisionModeSuggest, config.DecisionOnFailureDegraded, "", nil,
		func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{StructuredContent: decideAnswer("gemini-4-neon-xhigh", "GEMINI_SUB", nil)}, nil
		})
	seedQuota(m, 0, true)
	if _, err := m.normalizeRequest(StartRequest{Prompt: "review", Cwd: t.TempDir()}); err != nil {
		t.Fatalf("normalizeRequest: %v", err)
	}
	in := (*captured)["input"].(map[string]any)
	obs := in["quota_observations"].([]any)
	if len(obs) == 0 {
		t.Fatal("no quota observations")
	}
	if obs[0].(map[string]any)["status"] != "exhausted" {
		t.Errorf("status = %v, want exhausted", obs[0])
	}
}

// T3 (red line: requestKey's Model field must read modelForKey, not Model):
// two requests that differ only in the decided model share one identity.
func TestRequestKeyIgnoresDecidedModel(t *testing.T) {
	a := StartRequest{Prompt: "review", Cwd: "/repo", Model: "gemini-4-neon-xhigh", Timeout: time.Minute}
	b := StartRequest{Prompt: "review", Cwd: "/repo", Model: "gemini-4-hydrogen", Timeout: time.Minute}
	km := "gemini-4-hydrogen" // the caller-visible model both runs normalized to
	a.keyModel, b.keyModel = &km, &km
	if requestKey(a) != requestKey(b) {
		t.Fatal("a re-decided model changed the request key; a retry with the same idempotency_key would be refused")
	}
	// And the identity stays the pre-decision model, not the decision output.
	if a.modelForKey() != "gemini-4-hydrogen" {
		t.Fatalf("modelForKey = %q", a.modelForKey())
	}
}

// A nil keyModel (a request built without normalize) keeps the pre-routing
// encoding: Model itself.
func TestRequestKeyNilKeyModelFallsBack(t *testing.T) {
	base := StartRequest{Prompt: "review", Cwd: "/repo", Model: "m", Timeout: time.Minute}
	if requestKey(base) != requestKey(StartRequest{Prompt: "review", Cwd: "/repo", Model: "m", Timeout: time.Minute}) {
		t.Fatal("identical literal requests diverged")
	}
	other := base
	other.Model = "other"
	if requestKey(base) == requestKey(other) {
		t.Fatal("changing Model on a non-normalized request did not change the key")
	}
}

// T8: the decision round-trips meta -> Status -> wire unchanged.
func TestStatusCarriesDecision(t *testing.T) {
	rec := &jobstore.DecisionRecord{
		Mode: "suggest", DecisionID: "d_x", PolicyID: "agy-model-selection",
		PolicyHash: "h1", PolicyLabel: "v1(h1)",
		Model: "gemini-4-neon-xhigh", Channel: "GEMINI_SUB",
		Recommended: "glm5.3", Degraded: "no ranked model within this server's model whitelist",
	}
	meta := jobstore.Meta{ID: "j1", Decision: rec}
	st := Status{Decision: meta.Decision}
	if st.Decision != rec || st.Decision.DecisionID != "d_x" || st.Decision.Recommended != "glm5.3" {
		t.Fatalf("status decision = %+v", st.Decision)
	}
}

// T9 (doctor): off names the knobs and passes; enabled+reachable passes with
// the policy identity; enabled+unreachable fails.
func TestDoctorDecisionCheck(t *testing.T) {
	off := New(config.Config{StateDir: t.TempDir(), MaxConcurrency: 4})
	if got := off.checkDecision(context.Background()); got.Status != CheckPass || !strings.Contains(got.Detail, "off") {
		t.Fatalf("off check = %+v, want a passing disabled line", got)
	}
	m, _, _ := newDecisionManager(t, config.DecisionModeSuggest, config.DecisionOnFailureDegraded, "", nil, nil)
	if got := m.checkDecision(context.Background()); got.Status != CheckPass || !strings.Contains(got.Detail, "v1(h1)") {
		t.Fatalf("enabled check = %+v, want a pass naming the policy label", got)
	}
	dead := New(config.Config{
		StateDir: t.TempDir(), MaxConcurrency: 4,
		Decision: config.DecisionConfig{
			Mode: config.DecisionModeSuggest, OnFailure: config.DecisionOnFailureRefuse,
			Endpoint: deadEndpoint(), PolicyID: "agy-model-selection",
			Scenario: "model_selection", Task: "execute", Timeout: time.Second,
		},
	})
	if got := dead.checkDecision(context.Background()); got.Status != CheckFail {
		t.Fatalf("unreachable check = %+v, want FAIL", got)
	}
}
