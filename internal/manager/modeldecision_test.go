package manager

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/tphakala/agy-mcp/v2/internal/config"
	"github.com/tphakala/agy-mcp/v2/internal/decision"
	"github.com/tphakala/agy-mcp/v2/internal/jobstore"
	"github.com/tphakala/agy-mcp/v2/internal/policy"
)

// agyCatalog is the inspect_policy answer of the agy-dedicated policy the
// deployment runs: candidates keyed by agy model ids, so a recommendation is
// directly runnable as --model. (The catalog must share agy's model
// namespace: agy takes only agy model ids, and the deployment's live catalog
// carries effort-suffixed ids like gemini-4-hydrogen-xhigh.)
var agyCatalog = map[string]any{
	"policy_id": "agy-model-selection",
	"version":   map[string]any{"revision": 1, "hash": "h1", "label": "v1(h1)"},
	"candidates": []any{
		map[string]any{"model_id": "gemini-4-neon-xhigh", "channel": "GEMINI_SUB", "status": "enabled", "tasks": []any{"plan", "review_code", "review_plan", "execute", "investigate"}, "base_score": 0.92},
		map[string]any{"model_id": "gemini-4-hydrogen-xhigh", "channel": "GEMINI_SUB", "status": "enabled", "tasks": []any{"plan", "review_code", "review_plan", "execute", "investigate"}, "base_score": 0.90},
	},
	"capacity": 8, "channels": []any{"GEMINI_SUB"},
}

func catalogHandler() mcp.ToolHandler {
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

// decideCapture records decide/inspect calls. The handlers run on the MCP
// server's own goroutines, so the counters are mutex-guarded for -race
// cleanliness.
type decideCapture struct {
	mu       sync.Mutex
	decides  int
	inspects int
	args     map[string]any
}

func (c *decideCapture) recordDecide(args map[string]any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.decides++
	c.args = args
}

func (c *decideCapture) recordInspect() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.inspects++
}

func (c *decideCapture) decideCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.decides
}

func (c *decideCapture) inspectCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.inspects
}

func (c *decideCapture) last() map[string]any {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.args
}

// newDecisionManager starts a fake decision-service (decide + inspect_policy)
// and a manager whose routing points at it. It returns the manager, the
// decide capture, and the service URL.
func newDecisionManager(t *testing.T, mode, onFailure, defaultModel string, allowed []string, decide func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error)) (*Manager, *decideCapture, string) {
	t.Helper()
	srv := mcp.NewServer(&mcp.Implementation{Name: "fake-decision-service", Version: "0"}, nil)
	objSchema := json.RawMessage(`{"type": "object"}`)
	caps := &decideCapture{}
	if decide != nil {
		srv.AddTool(&mcp.Tool{Name: "decide", InputSchema: objSchema}, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			var m map[string]any
			if len(req.Params.Arguments) > 0 && json.Unmarshal(req.Params.Arguments, &m) == nil {
				caps.recordDecide(m)
			}
			return decide(ctx, req)
		})
	}
	srv.AddTool(&mcp.Tool{Name: "inspect_policy", InputSchema: objSchema}, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		caps.recordInspect()
		return catalogHandler()(ctx, req)
	})
	ts := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(r *http.Request) *mcp.Server { return srv }, nil))
	t.Cleanup(ts.Close)
	if onFailure == "" {
		onFailure = config.DecisionOnFailureDegraded
	}
	m := newManager(t, managerOpts{
		defaultModel: defaultModel,
		pol:          policy.Policy{AllowedModels: allowed},
		decision: config.DecisionConfig{
			Mode:      mode,
			OnFailure: onFailure,
			Endpoint:  ts.URL,
			PolicyID:  "agy-model-selection",
			Scenario:  "model_selection",
			Task:      "execute",
			Timeout:   2 * time.Second,
		},
	})
	return m, caps, ts.URL
}

func deadEndpoint() string {
	ts := httptest.NewServer(http.NotFoundHandler())
	ts.Close()
	return ts.URL
}

func decidedManager(t *testing.T, mode, onFailure, defaultModel string, allowed []string, decide func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error)) (*Manager, *decideCapture) {
	t.Helper()
	m, caps, _ := newDecisionManager(t, mode, onFailure, defaultModel, allowed, decide)
	return m, caps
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

// normalizeDecide runs normalize plus the post-claim decide hook, the pair
// StartJob executes for a genuinely new job. (Red line for the decide wiring:
// StartJob calls decideAndCheck; removing that call turns the decide
// assertions here into failures only if the test went through StartJob, which
// modeldecision_startjob_posix_test.go covers on the spawn platforms.)
func normalizeDecide(t *testing.T, m *Manager, req StartRequest) StartRequest {
	t.Helper()
	normed, err := m.normalizeRequest(req)
	if err != nil {
		t.Fatalf("normalizeRequest: %v", err)
	}
	if !normed.deferModelCheck {
		t.Fatalf("deferModelCheck = false, want the decision deferred past the idempotency claim")
	}
	decided, err := m.decideAndCheck(normed)
	if err != nil {
		t.Fatalf("decideAndCheck: %v", err)
	}
	return decided
}

// T1 (red line: the decideAndCheck call in StartJob, and applyModelDecision's
// decide call inside it): suggest mode decides an omitted model, records the
// audit trail, and pins keyModel to the caller-visible model that preceded
// the decision. normalize itself must not decide.
func TestApplyModelDecisionSuggestDecidesOmittedModel(t *testing.T) {
	m, caps := decidedManager(t, config.DecisionModeSuggest, config.DecisionOnFailureDegraded, "gemini-4-hydrogen-xhigh", nil,
		func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{StructuredContent: decideAnswer("gemini-4-neon-xhigh", "GEMINI_SUB", nil)}, nil
		})
	normed, err := m.normalizeRequest(StartRequest{Prompt: "review", Cwd: t.TempDir()})
	if err != nil {
		t.Fatalf("normalizeRequest: %v", err)
	}
	if normed.Model != "gemini-4-hydrogen-xhigh" {
		t.Fatalf("normalize Model = %q, want the pre-decision default", normed.Model)
	}
	if normed.decision != nil || !normed.deferModelCheck {
		t.Fatalf("normalize decided (record %+v, defer %v), want deferral only", normed.decision, normed.deferModelCheck)
	}
	req, err := m.decideAndCheck(normed)
	if err != nil {
		t.Fatalf("decideAndCheck: %v", err)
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
	// keyModel keeps the pre-decision caller-visible model, so an idempotency
	// retry re-keys identically even if the service now recommends the other
	// catalog entry.
	if req.keyModel == nil || *req.keyModel != "gemini-4-hydrogen-xhigh" {
		t.Fatalf("keyModel = %v, want the pre-decision default", req.keyModel)
	}
	if caps.decideCount() != 1 {
		t.Fatalf("decide called %d times", caps.decideCount())
	}
}

// T2: suggest mode keeps a caller-pinned model and records why nothing was
// consulted; the decide service is never called.
func TestNormalizeSuggestKeepsExplicitModel(t *testing.T) {
	m, caps := decidedManager(t, config.DecisionModeSuggest, config.DecisionOnFailureDegraded, "", nil,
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
	if req.deferModelCheck {
		t.Fatal("deferModelCheck set for a suggest run with a pinned model")
	}
	if caps.decideCount() != 0 {
		t.Fatalf("decide called %d times", caps.decideCount())
	}
	// The StartJob post-claim hook runs unconditionally, so it must be a
	// no-op for a finalized model (audit R-01: without the deferModelCheck
	// gate, suggest with an explicit model got decided and overridden on the
	// real StartJob path). Red line: removing the gate in decideAndCheck.
	decided, err := m.decideAndCheck(req)
	if err != nil {
		t.Fatalf("decideAndCheck on a finalized model: %v", err)
	}
	if decided.Model != "gemini-3.1-pro-high" {
		t.Fatalf("decideAndCheck overwrote the caller's model with %q", decided.Model)
	}
	if decided.decision == nil || decided.decision.Degraded != decisionSkippedExplicit {
		t.Fatalf("decision record = %+v, want the skipped-explicit reason preserved", decided.decision)
	}
	if caps.decideCount() != 0 {
		t.Fatalf("decide called %d times on the post-claim path", caps.decideCount())
	}
}

// T9: enforce mode runs the decision even for a caller-pinned model, and the
// caller's model rides as the decision's first preference. The operator's
// DefaultModel must not bias an omitted-model decide (audit F-12).
func TestApplyModelDecisionEnforceOverridesExplicitModel(t *testing.T) {
	m, caps := decidedManager(t, config.DecisionModeEnforce, config.DecisionOnFailureDegraded, "", nil,
		func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{StructuredContent: decideAnswer("gemini-4-neon-xhigh", "GEMINI_SUB", nil)}, nil
		})
	req := normalizeDecide(t, m, StartRequest{Prompt: "review", Cwd: t.TempDir(), Model: "gemini-3.1-pro-high"})
	if req.Model != "gemini-4-neon-xhigh" {
		t.Fatalf("Model = %q, want the decided model", req.Model)
	}
	if req.keyModel == nil || *req.keyModel != "gemini-3.1-pro-high" {
		t.Fatalf("keyModel = %v, want the caller's model (identity unchanged by the decision)", req.keyModel)
	}
	in := caps.last()["input"].(map[string]any)
	prefs := in["preferences"].(map[string]any)
	order := prefs["model_order"].([]any)
	if len(order) != 1 || order[0] != "gemini-3.1-pro-high" {
		t.Fatalf("model_order = %v, want the caller's model as first preference", order)
	}
}

// An omitted model in suggest mode carries no preference at all: the
// operator's DefaultModel is the degraded fallback, not a hint to the policy.
func TestApplyModelDecisionSuggestOmittedSendsNoPreference(t *testing.T) {
	m, caps := decidedManager(t, config.DecisionModeSuggest, config.DecisionOnFailureDegraded, "gemini-4-hydrogen-xhigh", nil,
		func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{StructuredContent: decideAnswer("gemini-4-neon-xhigh", "GEMINI_SUB", nil)}, nil
		})
	req := normalizeDecide(t, m, StartRequest{Prompt: "review", Cwd: t.TempDir()})
	if req.Model != "gemini-4-neon-xhigh" {
		t.Fatalf("Model = %q", req.Model)
	}
	in := caps.last()["input"].(map[string]any)
	if _, has := in["preferences"]; has {
		t.Fatalf("preferences = %v, want none for an omitted model", in["preferences"])
	}
}

// T4a: the whitelist overrides the recommendation with the first ranked model
// it admits, preserving the unfiltered pick in the record.
func TestApplyModelDecisionWhitelistOverridesRecommendation(t *testing.T) {
	m, _ := decidedManager(t, config.DecisionModeSuggest, config.DecisionOnFailureDegraded, "", []string{"gemini-4-hydrogen-xhigh"},
		func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{StructuredContent: decideAnswer("glm5.3", "GLM_SUB", []map[string]any{
				{"model_id": "glm5.3", "channel": "GLM_SUB", "score": 0.9},
				{"model_id": "gemini-4-hydrogen-xhigh", "channel": "GEMINI_SUB", "score": 0.8},
			})}, nil
		})
	req := normalizeDecide(t, m, StartRequest{Prompt: "review", Cwd: t.TempDir()})
	if req.Model != "gemini-4-hydrogen-xhigh" {
		t.Fatalf("Model = %q, want the whitelisted rank", req.Model)
	}
	if req.decision.Recommended != "glm5.3" || req.decision.Model != "gemini-4-hydrogen-xhigh" {
		t.Fatalf("decision record = %+v, want recommended vs selected preserved", req.decision)
	}
}

// T4b: nothing ranked inside the whitelist degrades to the pre-decision
// model with the reason recorded.
func TestApplyModelDecisionNoWhitelistedRecommendationDegrades(t *testing.T) {
	m, _ := decidedManager(t, config.DecisionModeSuggest, config.DecisionOnFailureDegraded, "gemini-4-hydrogen-xhigh", []string{"gemini-4-neon-xhigh", "gemini-4-hydrogen-xhigh"},
		func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{StructuredContent: decideAnswer("glm5.3", "GLM_SUB", nil)}, nil
		})
	req := normalizeDecide(t, m, StartRequest{Prompt: "review", Cwd: t.TempDir()})
	if req.Model != "gemini-4-hydrogen-xhigh" {
		t.Fatalf("Model = %q, want the pre-decision default", req.Model)
	}
	if req.decision == nil || !strings.Contains(req.decision.Degraded, "whitelist") {
		t.Fatalf("decision record = %+v, want the whitelist degrade reason", req.decision)
	}
}

// T4c: the whitelist admits nothing the policy offers, so no decide is sent;
// the failure semantics apply directly. Refuse mode pins the path. Under
// degraded semantics the no-admissible branch can also surface as a normal
// degraded start: a DefaultModel inside the server whitelist but outside the
// policy catalog passes CheckModelAllowed, so the run proceeds on it with
// the no-admissible reason recorded (audit N-03: the earlier wording denied
// that path).
func TestApplyModelDecisionNoAdmissibleCandidateSkipsDecide(t *testing.T) {
	m, caps := decidedManager(t, config.DecisionModeSuggest, config.DecisionOnFailureRefuse, "", []string{"claude-opus-5-5-high"},
		func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			t.Error("decide must not run when the whitelist admits no catalog candidate")
			return &mcp.CallToolResult{StructuredContent: decideAnswer("glm5.3", "GLM_SUB", nil)}, nil
		})
	normed, err := m.normalizeRequest(StartRequest{Prompt: "review", Cwd: t.TempDir()})
	if err != nil {
		t.Fatalf("normalizeRequest: %v", err)
	}
	_, decideErr := m.decideAndCheck(normed)
	if decideErr == nil {
		t.Fatal("decideAndCheck succeeded, want the no-admissible refusal")
	}
	if !strings.Contains(decideErr.Error(), "no whitelisted candidate") {
		t.Fatalf("refusal = %v, want the no-admissible reason", decideErr)
	}
	if caps.decideCount() != 0 {
		t.Fatalf("decide called %d times", caps.decideCount())
	}
}

// T5a: an unreachable service degrades to the pre-decision model, with a
// sanitized reason (no endpoint URL, no transport detail).
func TestApplyModelDecisionUnreachableServiceDegrades(t *testing.T) {
	m := newManager(t, managerOpts{
		defaultModel: "gemini-4-hydrogen-xhigh",
		decision: config.DecisionConfig{
			Mode: config.DecisionModeSuggest, OnFailure: config.DecisionOnFailureDegraded,
			Endpoint: deadEndpoint(), PolicyID: "agy-model-selection",
			Scenario: "model_selection", Task: "execute", Timeout: time.Second,
		},
	})
	req := normalizeDecide(t, m, StartRequest{Prompt: "review", Cwd: t.TempDir()})
	if req.Model != "gemini-4-hydrogen-xhigh" {
		t.Fatalf("Model = %q, want the DefaultModel fallback", req.Model)
	}
	if req.decision == nil || req.decision.Degraded == "" || strings.Contains(req.decision.Degraded, "http") {
		t.Fatalf("decision record = %+v, want a sanitized degrade reason", req.decision)
	}
}

// T5b: the same failure under refuse semantics fails the start, and the
// refusal error is sanitized too (no endpoint URL).
func TestApplyModelDecisionUnreachableServiceRefuses(t *testing.T) {
	m := newManager(t, managerOpts{
		stateDir: t.TempDir(), maxConcurrency: 4,
		decision: config.DecisionConfig{
			Mode: config.DecisionModeSuggest, OnFailure: config.DecisionOnFailureRefuse,
			Endpoint: deadEndpoint(), PolicyID: "agy-model-selection",
			Scenario: "model_selection", Task: "execute", Timeout: time.Second,
		},
	})
	normed, err := m.normalizeRequest(StartRequest{Prompt: "review", Cwd: t.TempDir()})
	if err != nil {
		t.Fatalf("normalizeRequest: %v", err)
	}
	if _, err = m.decideAndCheck(normed); err == nil {
		t.Fatal("decideAndCheck succeeded, want a refusal")
	}
	if strings.Contains(err.Error(), "http") {
		t.Fatalf("refusal leaked an endpoint URL: %v", err)
	}
}

// T6: the decide input carries the task, the whitelist-projected restriction
// and fresh quota materials for the candidates the quota probe can vouch for.
func TestApplyModelDecisionDecideInputMapping(t *testing.T) {
	m, caps := decidedManager(t, config.DecisionModeSuggest, config.DecisionOnFailureDegraded, "", []string{"gemini-4-neon-xhigh", "gemini-4-hydrogen-xhigh"},
		func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{StructuredContent: decideAnswer("gemini-4-neon-xhigh", "GEMINI_SUB", nil)}, nil
		})
	seedQuota(m, 0.12, false)
	req := normalizeDecide(t, m, StartRequest{Prompt: "review", Cwd: t.TempDir()})
	if req.Model != "gemini-4-neon-xhigh" {
		t.Fatalf("Model = %q", req.Model)
	}
	in := caps.last()["input"].(map[string]any)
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

// T6b: an exhausted group reads as exhausted and keeps the zero remaining
// serialized (audit F-08: omitempty dropped the exhausted signal).
func TestApplyModelDecisionDecideInputQuotaExhausted(t *testing.T) {
	m, caps := decidedManager(t, config.DecisionModeSuggest, config.DecisionOnFailureDegraded, "", nil,
		func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{StructuredContent: decideAnswer("gemini-4-neon-xhigh", "GEMINI_SUB", nil)}, nil
		})
	seedQuota(m, 0, true)
	req := normalizeDecide(t, m, StartRequest{Prompt: "review", Cwd: t.TempDir()})
	if req.Model != "gemini-4-neon-xhigh" {
		t.Fatalf("Model = %q", req.Model)
	}
	in := caps.last()["input"].(map[string]any)
	obs := in["quota_observations"].([]any)
	if len(obs) == 0 {
		t.Fatal("no quota observations")
	}
	o := obs[0].(map[string]any)
	if o["status"] != "exhausted" {
		t.Fatalf("status = %v, want exhausted", o["status"])
	}
	if rem, has := o["remaining"]; !has || rem != 0.0 {
		t.Fatalf("remaining = %v (present %v), want the exhausted zero serialized", rem, has)
	}
}

// T3 (red line: requestKey's Model field must read modelForKey, not Model):
// two requests that differ only in the decided model share one identity.
func TestRequestKeyIgnoresDecidedModel(t *testing.T) {
	a := StartRequest{Prompt: "review", Cwd: "/repo", Model: "gemini-4-neon-xhigh", Timeout: time.Minute}
	b := StartRequest{Prompt: "review", Cwd: "/repo", Model: "gemini-4-hydrogen-xhigh", Timeout: time.Minute}
	km := "gemini-4-hydrogen-xhigh" // the caller-visible model both runs normalized to
	a.keyModel, b.keyModel = &km, &km
	if requestKey(a) != requestKey(b) {
		t.Fatal("a re-decided model changed the request key; a retry with the same idempotency_key would be refused")
	}
	if a.modelForKey() != "gemini-4-hydrogen-xhigh" {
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

// Concurrent callers must join one catalog fetch: N goroutines on a cold
// cache yield exactly one inspect_policy call, every caller gets a real
// catalog (never the zero value), and the inflight slot is cleared. Red line
// for audit R-02: publishing the flight after close(done) races and hands
// followers a nil catalog; running the gate with -race catches the write.
func TestPolicyCatalogConcurrentSingleFlight(t *testing.T) {
	m, caps := decidedManager(t, config.DecisionModeSuggest, config.DecisionOnFailureDegraded, "", nil,
		func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{StructuredContent: decideAnswer("gemini-4-neon-xhigh", "GEMINI_SUB", nil)}, nil
		})
	const callers = 10
	cats := make([]*decision.PolicyCatalog, callers)
	errs := make([]error, callers)
	var wg sync.WaitGroup
	for i := range callers {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			cat, err := m.policyCatalog(t.Context())
			cats[i], errs[i] = cat, err
		}(i)
	}
	wg.Wait()
	for i := range callers {
		if errs[i] != nil {
			t.Fatalf("caller %d: %v", i, errs[i])
		}
		if cats[i] == nil || len(cats[i].Candidates) != 2 {
			t.Fatalf("caller %d got catalog %+v, want the real catalog", i, cats[i])
		}
	}
	if got := caps.inspectCount(); got != 1 {
		t.Fatalf("inspect_policy calls = %d, want 1 (singleflight)", got)
	}
	m.decisionMu.Lock()
	inflight := m.catalogInflight
	m.decisionMu.Unlock()
	if inflight != nil {
		t.Error("catalogInflight not cleared after completion")
	}
}

// T7 (audit F-07: the previous version of this test was a tautology): the
// decision audit must survive the real store-to-Status path. Red line:
// removing the Decision fill in Status turns this red.
func TestStatusCarriesDecisionFromStore(t *testing.T) {
	m := newManager(t, managerOpts{stateDir: t.TempDir(), maxConcurrency: 4})
	rec := &jobstore.DecisionRecord{
		Mode: "suggest", DecisionID: "d_x", PolicyID: "agy-model-selection",
		PolicyHash: "h1", PolicyLabel: "v1(h1)",
		Model: "gemini-4-neon-xhigh", Channel: "GEMINI_SUB",
		Recommended: "glm5.3", Degraded: "no ranked model within this server's model whitelist",
	}
	meta := jobstore.Meta{ID: "j-dec-status", Prompt: "p", StartedAt: m.now(), PID: 123456, Decision: rec}
	if _, err := m.store.Create(meta); err != nil {
		t.Fatalf("Create: %v", err)
	}
	st, err := m.Status("j-dec-status")
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if st.Decision == nil {
		t.Fatal("Status dropped the decision record")
	}
	if st.Decision.DecisionID != "d_x" || st.Decision.Recommended != "glm5.3" || st.Decision.Degraded == "" {
		t.Fatalf("Status decision = %+v", st.Decision)
	}
}

// T9 (doctor): off names the knobs and passes; enabled+reachable passes with
// the policy identity; enabled+unreachable fails; a zero-valued DecisionConfig
// reads as off, not as an empty mode name.
func TestDoctorDecisionCheck(t *testing.T) {
	off := newManager(t, managerOpts{stateDir: t.TempDir(), maxConcurrency: 4})
	if got := off.checkDecision(t.Context()); got.Status != CheckPass || !strings.Contains(got.Detail, "off") || strings.Contains(got.Detail, "=;") {
		t.Fatalf("off check = %+v, want a passing disabled line without an empty mode", got)
	}
	m, _, _ := newDecisionManager(t, config.DecisionModeSuggest, config.DecisionOnFailureDegraded, "", nil, nil)
	if got := m.checkDecision(t.Context()); got.Status != CheckPass || !strings.Contains(got.Detail, "v1(h1)") {
		t.Fatalf("enabled check = %+v, want a pass naming the policy label", got)
	}
	dead := newManager(t, managerOpts{
		stateDir: t.TempDir(), maxConcurrency: 4,
		decision: config.DecisionConfig{
			Mode: config.DecisionModeSuggest, OnFailure: config.DecisionOnFailureRefuse,
			Endpoint: deadEndpoint(), PolicyID: "agy-model-selection",
			Scenario: "model_selection", Task: "execute", Timeout: time.Second,
		},
	})
	if got := dead.checkDecision(t.Context()); got.Status != CheckFail {
		t.Fatalf("unreachable check = %+v, want FAIL", got)
	}
}

// The catalog caches: two decides within the TTL share one inspect_policy
// fetch; past the TTL the next decide re-fetches. (Red line: removing the
// cache check in policyCatalog turns the second assertion red.)
func TestPolicyCatalogCachedWithinTTL(t *testing.T) {
	m, caps := decidedManager(t, config.DecisionModeSuggest, config.DecisionOnFailureDegraded, "", nil,
		func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{StructuredContent: decideAnswer("gemini-4-neon-xhigh", "GEMINI_SUB", nil)}, nil
		})
	decided := func() {
		t.Helper()
		normed, err := m.normalizeRequest(StartRequest{Prompt: "review", Cwd: t.TempDir()})
		if err != nil {
			t.Fatalf("normalizeRequest: %v", err)
		}
		if _, err = m.decideAndCheck(normed); err != nil {
			t.Fatalf("decideAndCheck: %v", err)
		}
	}
	decided()
	decided()
	if caps.decideCount() != 2 || caps.inspectCount() != 1 {
		t.Fatalf("decides=%d inspects=%d, want 2 decides on 1 catalog fetch", caps.decideCount(), caps.inspectCount())
	}
	// Advance the clock past the TTL: the next decide must re-fetch.
	m.decisionMu.Lock()
	m.decisionCatalogUntil = m.now().Add(-time.Nanosecond)
	m.decisionMu.Unlock()
	decided()
	if caps.inspectCount() != 2 {
		t.Fatalf("inspects after TTL = %d, want a re-fetch", caps.inspectCount())
	}
}

// A doctor probe failure that is not an unreachability (here: an invalid
// token file) must report its own class, never a hardcoded "unreachable"
// (audit R-04: the previous wording misdiagnosed token/refused/malformed
// failures). Red line: the checkDecision failure formatting.
func TestDoctorDecisionCheckTokenFailure(t *testing.T) {
	tokenFile := t.TempDir() + "/token"
	if err := os.WriteFile(tokenFile, []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	m := newManager(t, managerOpts{
		stateDir: t.TempDir(), maxConcurrency: 4,
		decision: config.DecisionConfig{
			Mode: config.DecisionModeSuggest, OnFailure: config.DecisionOnFailureRefuse,
			Endpoint: "http://192.168.5.42:8340/mcp", TokenFile: tokenFile,
			PolicyID: "agy-model-selection", Scenario: "model_selection",
			Task: "execute", Timeout: time.Second,
		},
	})
	got := m.checkDecision(t.Context())
	if got.Status != CheckFail {
		t.Fatalf("check = %+v, want FAIL", got)
	}
	if !strings.Contains(got.Detail, "token") || strings.Contains(got.Detail, "unreachable") {
		t.Fatalf("detail = %q, want the token class without an unreachable claim", got.Detail)
	}
}

// A degraded decision whose fallback model the whitelist refuses must carry
// the degrade reason in the refusal, so the caller can tell a decision
// outage from a configuration mismatch (audit R-08/N-04). Red line: the
// reason attachment in decideAndCheck.
func TestDecideAndCheckWhitelistRefusalCarriesDegradeReason(t *testing.T) {
	m, _ := decidedManager(t, config.DecisionModeSuggest, config.DecisionOnFailureDegraded, "", []string{"claude-opus-5-5-high"},
		func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{StructuredContent: decideAnswer("gemini-4-neon-xhigh", "GEMINI_SUB", nil)}, nil
		})
	// No DefaultModel: the degraded fallback is the empty model, which the
	// whitelist refuses; the decision itself never ran (whitelist-projected
	// restriction admits the catalog, so the decide fires and fails)... use
	// an unreachable endpoint for a clean degraded path instead.
	m = newManager(t, managerOpts{
		stateDir: t.TempDir(), maxConcurrency: 4,
		pol: policy.Policy{AllowedModels: []string{"claude-opus-5-5-high"}},
		decision: config.DecisionConfig{
			Mode: config.DecisionModeSuggest, OnFailure: config.DecisionOnFailureDegraded,
			Endpoint: deadEndpoint(), PolicyID: "agy-model-selection",
			Scenario: "model_selection", Task: "execute", Timeout: time.Second,
		},
	})
	normed, err := m.normalizeRequest(StartRequest{Prompt: "review", Cwd: t.TempDir()})
	if err != nil {
		t.Fatalf("normalizeRequest: %v", err)
	}
	_, decideErr := m.decideAndCheck(normed)
	if decideErr == nil {
		t.Fatal("decideAndCheck succeeded, want the whitelist refusal with the degrade reason")
	}
	if !strings.Contains(decideErr.Error(), "(after model decision:") {
		t.Fatalf("refusal = %v, want the attached degrade reason", decideErr)
	}
	if strings.Contains(decideErr.Error(), "http") {
		t.Fatalf("refusal leaked an endpoint URL: %v", decideErr)
	}
}
