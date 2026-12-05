// Package decision is agy-mcp's client for the decision-service
// model_selection scenario: it asks the remote policy which model a run
// should use and reduces the answer to the model id agy accepts. The service
// is an MCP server over streamable HTTP; every Decide call opens a
// short-lived session, because decisions are independent and never persist
// preferences or materials across calls (decision-service contract).
//
// The client carries no policy of its own beyond the whitelist Select
// applies: what to ask (task, quota materials, restriction), and what to do
// when the call fails, are the caller's decisions (see the manager's
// applyModelDecision and AGY_MCP_MODEL_DECISION in internal/config).
package decision

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Task values the model_selection scenario accepts on its input
// (decision-service list_scenarios, inspected 2026-12-05).
const (
	TaskPlan        = "plan"
	TaskReviewCode  = "review_code"
	TaskReviewPlan  = "review_plan"
	TaskExecute     = "execute"
	TaskInvestigate = "investigate"
)

// Quota statuses a quota_observations entry carries, and the only source
// label the scenario schema accepts for request-sent materials.
const (
	StatusAvailable = "available"
	StatusExhausted = "exhausted"
	SourceRequest   = "request"
)

// Candidate names one model on one channel: the (model_id, channel) pair the
// scenario's catalog and materials are keyed by.
type Candidate struct {
	ModelID string `json:"model_id"`
	Channel string `json:"channel"`
}

// Preferences nudges ranking without constraining it.
type Preferences struct {
	ModelOrder []string `json:"model_order,omitempty"`
}

// QuotaObservation carries one fresh per-candidate quota reading. Remaining
// is a fraction in [0, 1]; ObservedAt and ResetAt are unix milliseconds. The
// scenario marks a reading stale beyond the policy's freshness window and
// then ignores it, so a caller must only send what a probe actually
// produced.
type QuotaObservation struct {
	Candidate  Candidate `json:"candidate"`
	Status     string    `json:"status"`
	Remaining  float64   `json:"remaining,omitempty"`
	Unit       string    `json:"unit,omitempty"`
	ObservedAt int64     `json:"observed_at"`
	ResetAt    int64     `json:"reset_at,omitempty"`
	Source     string    `json:"source"`
}

// DecisionInput is the model_selection scenario input. An omitted field lets
// the policy's own defaults apply.
type DecisionInput struct {
	Task              string             `json:"task"`
	Preferences       *Preferences       `json:"preferences,omitempty"`
	RestrictTo        []Candidate        `json:"restrict_to,omitempty"`
	QuotaObservations []QuotaObservation `json:"quota_observations,omitempty"`
}

// PolicyCandidate is one catalog entry inspect_policy reports.
type PolicyCandidate struct {
	ModelID   string   `json:"model_id"`
	Channel   string   `json:"channel"`
	Status    string   `json:"status"`
	Tasks     []string `json:"tasks"`
	BaseScore float64  `json:"base_score"`
}

// PolicyCatalog is the reduced inspect_policy answer.
type PolicyCatalog struct {
	PolicyID   string
	Revision   int
	Hash       string
	Label      string
	Candidates []PolicyCandidate
}

// Outcome is one decided model selection, reduced to what agy-mcp needs.
type Outcome struct {
	DecisionID  string
	PolicyID    string
	PolicyHash  string
	PolicyLabel string
	// Model and Channel are the selected pair after Select applied the
	// whitelist; empty when nothing ranked was admitted, which leaves the
	// failure semantics (degraded or refuse) to the caller.
	Model   string
	Channel string
	// Recommended is the unfiltered top recommendation, kept for the audit
	// trail even when the whitelist overrode it.
	Recommended string
}

// Client calls one decision-service MCP endpoint. It is safe for concurrent
// use; each call opens and closes its own session.
type Client struct {
	endpoint  string
	tokenFile string
	scenario  string
	policyID  string
	http      *http.Client
}

// NewClient builds a client. tokenFile, when set, names a file whose trimmed
// contents are the bearer token sent on every request; it is read per call,
// so rotation does not need a restart, and an unreadable or malformed token
// fails that call. timeout bounds each HTTP request of an exchange (an
// exchange is initialize, the tools/call, and their transports' closing
// traffic), not the whole exchange, so the caller should also bound its
// context when it needs a hard wall-clock cap.
func NewClient(endpoint, tokenFile, scenario, policyID string, timeout time.Duration) *Client {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	c := &Client{
		endpoint:  endpoint,
		tokenFile: tokenFile,
		scenario:  scenario,
		policyID:  policyID,
		http:      &http.Client{Timeout: timeout},
	}
	if tokenFile != "" {
		c.http.Transport = &authTransport{base: c.http.Transport, tokenFile: tokenFile}
	}
	return c
}

// call runs one tools/call against the endpoint on a fresh session.
func (c *Client) call(ctx context.Context, tool string, args map[string]any) (*mcp.CallToolResult, error) {
	client := mcp.NewClient(&mcp.Implementation{Name: "agy-mcp", Version: "2"}, nil)
	transport := &mcp.StreamableClientTransport{
		Endpoint:   c.endpoint,
		HTTPClient: c.http,
		// A decide is request-response only; the standalone SSE stream the
		// client otherwise opens would pin a second connection per call that
		// nothing on this path consumes.
		DisableStandaloneSSE: true,
	}
	sess, err := client.Connect(ctx, transport, nil)
	if err != nil {
		return nil, fmt.Errorf("decision-service connect: %w", err)
	}
	defer sess.Close()
	res, err := sess.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: args})
	if err != nil {
		return nil, fmt.Errorf("decision-service %s: %w", tool, err)
	}
	if res.IsError {
		return nil, fmt.Errorf("decision-service %s refused: %s", tool, firstText(res))
	}
	return res, nil
}

// Decide asks the scenario for one model decision under the client's policy
// and reduces it through the whitelist: allowed names the model ids this
// server may run (empty admits everything). agentID is the session-scoped
// caller identity the service requires on every decide; the manager derives
// it per run. A decision whose whole ranking sits outside the whitelist
// yields an Outcome with an empty Model, not an error: that is a
// policy/whitelist mismatch for the caller to classify, not a transport
// failure.
func (c *Client) Decide(ctx context.Context, in DecisionInput, allowed []string, agentID string) (*Outcome, error) {
	args := map[string]any{
		"agent_id":    agentID,
		"scenario_id": c.scenario,
		"input":       in,
	}
	if c.policyID != "" {
		args["policy_id"] = c.policyID
	}
	res, err := c.call(ctx, "decide", args)
	if err != nil {
		return nil, err
	}
	var wire wireDecision
	if err := remarshal(res.StructuredContent, &wire); err != nil {
		return nil, fmt.Errorf("decision-service decide: decode structured result: %w", err)
	}
	if wire.Result.Recommendation == nil {
		return nil, fmt.Errorf("decision-service decide: result carries no recommendation (status %q)", wire.Status)
	}
	out := &Outcome{
		DecisionID:  wire.DecisionID,
		PolicyID:    wire.Versions.PolicyID,
		PolicyHash:  wire.Versions.PolicyHash,
		PolicyLabel: wire.Versions.PolicyLabel,
		Recommended: wire.Result.Recommendation.ModelID,
	}
	out.Model, out.Channel = Select(wire.Result.Recommendation.ModelID, wire.Result.Recommendation.Channel, wire.Result.Ranking, allowed)
	return out, nil
}

// Select picks the model to run: the recommendation when the whitelist
// admits it, else the first ranked candidate it admits, so an out-of-date
// recommendation does not cost the run its decision when a lower rank would
// satisfy the whitelist. An empty allowed list admits everything. Returns
// the selected pair, or two empty strings when nothing was admitted.
func Select(recommendedModel, recommendedChannel string, ranking []wireRank, allowed []string) (string, string) {
	admits := func(id string) bool {
		return len(allowed) == 0 || slices.Contains(allowed, id)
	}
	if admits(recommendedModel) {
		return recommendedModel, recommendedChannel
	}
	for _, r := range ranking {
		if admits(r.ModelID) {
			return r.ModelID, r.Channel
		}
	}
	return "", ""
}

// InspectPolicy fetches the policy catalog (read-only), so the caller can
// key quota materials and restrictions to the (model_id, channel) pairs the
// policy actually carries instead of guessing them.
func (c *Client) InspectPolicy(ctx context.Context) (*PolicyCatalog, error) {
	res, err := c.call(ctx, "inspect_policy", map[string]any{"policy_id": c.policyID})
	if err != nil {
		return nil, err
	}
	var wire wirePolicy
	if err := remarshal(res.StructuredContent, &wire); err != nil {
		return nil, fmt.Errorf("decision-service inspect_policy: decode structured result: %w", err)
	}
	cat := &PolicyCatalog{
		PolicyID: wire.PolicyID,
		Revision: wire.Version.Revision,
		Hash:     wire.Version.Hash,
		Label:    wire.Version.Label,
	}
	for _, cand := range wire.Candidates {
		cat.Candidates = append(cat.Candidates, PolicyCandidate{
			ModelID:   cand.ModelID,
			Channel:   cand.Channel,
			Status:    cand.Status,
			Tasks:     cand.Tasks,
			BaseScore: cand.BaseScore,
		})
	}
	return cat, nil
}

// remarshal re-encodes the SDK's decoded structured content so the wire
// types below own one shape. Decoding is deliberately lenient (unknown
// fields ignored): the service's payloads carry audit, archive and routing
// material this client does not consume, and must keep decoding when the
// service adds more.
func remarshal(v any, into any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, into)
}

// firstText renders the first text content of an error result, truncated, so
// a refusal surfaces its reason without dumping a payload into a log line.
func firstText(res *mcp.CallToolResult) string {
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			t := tc.Text
			if len(t) > 200 {
				t = t[:200] + "..."
			}
			return t
		}
	}
	return "(no text)"
}

// wireDecision mirrors the decide structuredContent this integration
// consumes (observed against decision-service with policy
// subscription-first v5, 2026-12-05; fields the service may add decode as
// zero values and are ignored).
type wireDecision struct {
	DecisionID string `json:"decision_id"`
	Status     string `json:"status"`
	Result     struct {
		Recommendation *struct {
			ModelID string `json:"model_id"`
			Channel string `json:"channel"`
		} `json:"recommendation"`
		Ranking []wireRank `json:"ranking"`
	} `json:"result"`
	Versions struct {
		PolicyID    string `json:"policy_id"`
		PolicyHash  string `json:"policy_hash"`
		PolicyLabel string `json:"policy_label"`
	} `json:"versions"`
}

type wireRank struct {
	ModelID string  `json:"model_id"`
	Channel string  `json:"channel"`
	Score   float64 `json:"score"`
}

type wirePolicy struct {
	PolicyID string `json:"policy_id"`
	Version  struct {
		Revision int    `json:"revision"`
		Hash     string `json:"hash"`
		Label    string `json:"label"`
	} `json:"version"`
	Candidates []struct {
		ModelID   string   `json:"model_id"`
		Channel   string   `json:"channel"`
		Status    string   `json:"status"`
		Tasks     []string `json:"tasks"`
		BaseScore float64  `json:"base_score"`
	} `json:"candidates"`
}

// authTransport adds the bearer token from the token file to every request.
// The file is read per request, so a rotated token needs no restart, and a
// bad file fails that request instead of pinning a stale secret in memory.
type authTransport struct {
	base      http.RoundTripper
	tokenFile string
}

func (a *authTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	token, err := readTokenFile(a.tokenFile)
	if err != nil {
		return nil, err
	}
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	base := a.base
	if base == nil {
		base = http.DefaultTransport
	}
	return base.RoundTrip(r)
}

// readTokenFile reads and validates a bearer-token file. The shape check
// (printable ASCII, 32..4096 bytes after trimming) mirrors the loader the
// deployment already uses for this service's credential file, so a wrong
// file (a config, a note, a binary) fails loudly here instead of as a
// baffling 401 at the service.
func readTokenFile(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("decision token file %s: %w", path, err)
	}
	t := strings.TrimSpace(string(b))
	if len(t) < 32 || len(t) > 4096 {
		return "", fmt.Errorf("decision token file %s: token is %d bytes, want 32..4096 after trimming", path, len(t))
	}
	for _, r := range t {
		if r < '!' || r > '~' {
			return "", fmt.Errorf("decision token file %s: token contains a non-printable-ASCII byte", path)
		}
	}
	return t, nil
}
