// Model-decision routing: the manager's side of AGY_MCP_MODEL_DECISION (the
// configuration lives in internal/config). applyModelDecision runs inside
// normalizeRequest so CheckRunOptions and everything downstream (args, quota,
// meta, status) sees the model that will actually run, while
// StartRequest.keyModel pins the caller-visible model for requestKey, so a
// decision (and a retry's re-decision) never changes a run's identity.
package manager

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"time"

	"github.com/tphakala/agy-mcp/v2/internal/config"
	"github.com/tphakala/agy-mcp/v2/internal/decision"
	"github.com/tphakala/agy-mcp/v2/internal/jobstore"
)

// decisionSkippedExplicit is the Degraded reason recorded when suggest mode
// left a caller-pinned model in place. It is not a failure: it says why no
// decision was consulted, so status can tell a skipped decision from a
// degraded one.
const decisionSkippedExplicit = "skipped: the caller pinned the model (suggest mode)"

// decisionCatalogTTL bounds how long the cached policy catalog feeds input
// building. It matches the quota snapshot floor (usageSnapshotFloor) so the
// materials and the restriction age together. A stale catalog only costs the
// next decide its client-side pre-filtering; the whitelist itself is
// re-checked downstream by CheckRunOptions, so no catalog, stale or missing,
// can let a disallowed model through.
const decisionCatalogTTL = 10 * time.Minute

// decisionEnabledCandidate is a catalog entry's status string that admits it
// into the restriction (inspect_policy reports status "enabled"; anything
// else, present or future, is treated as not offered).
const decisionEnabledCandidate = "enabled"

// applyModelDecision consults the decision service when the configuration
// says this run's model is up for selection, and applies the outcome under
// the configured failure semantics: degraded falls back to the pre-decision
// model with the reason recorded, refuse fails the start. explicit says
// whether the caller pinned a model. The whole exchange is capped by the
// configured decision timeout; a start must never hang on a slow policy.
func (m *Manager) applyModelDecision(req StartRequest, explicit bool) (StartRequest, error) {
	d := m.cfg.Decision
	if !d.Enabled() {
		return req, nil
	}
	// Suggest keeps a caller-pinned model: the decision only fills an omitted
	// default. Record why nothing was consulted so the audit trail can tell a
	// skipped decision from a degraded one.
	if d.Mode == config.DecisionModeSuggest && explicit {
		req.decision = &jobstore.DecisionRecord{Mode: d.Mode, PolicyID: d.PolicyID, Degraded: decisionSkippedExplicit}
		return req, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), d.Timeout)
	defer cancel()
	in, inErr := m.buildDecisionInput(ctx, d, req.modelForKey())
	// An unusable input (inspect_policy down) degrades exactly like a broken
	// decide: the decide still runs, unrestricted, and the whitelist filter on
	// its answer plus CheckRunOptions downstream keep it safe.
	var outcome *decision.Outcome
	var err error
	if inErr != nil {
		err = inErr
	} else {
		outcome, err = m.decisionClient.Decide(ctx, in, m.cfg.Policy.AllowedModels, m.decisionAgentID(req))
	}
	if err != nil {
		if d.RefuseOnFailure() {
			return StartRequest{}, fmt.Errorf("model decision (mode %s, policy %s): %w", d.Mode, d.PolicyID, err)
		}
		req.decision = &jobstore.DecisionRecord{Mode: d.Mode, PolicyID: d.PolicyID, Degraded: fmt.Sprintf("decide failed: %v", err)}
		return req, nil
	}
	if outcome.Model == "" {
		if d.RefuseOnFailure() {
			return StartRequest{}, fmt.Errorf("model decision: policy %s recommended %q, which this server's model whitelist does not admit", d.PolicyID, outcome.Recommended)
		}
		req.decision = &jobstore.DecisionRecord{
			Mode: d.Mode, DecisionID: outcome.DecisionID,
			PolicyID: outcome.PolicyID, PolicyHash: outcome.PolicyHash, PolicyLabel: outcome.PolicyLabel,
			Recommended: outcome.Recommended,
			Degraded:    "no ranked model within this server's model whitelist",
		}
		return req, nil
	}
	req.Model = modelID(outcome.Model)
	req.decision = &jobstore.DecisionRecord{
		Mode: d.Mode, DecisionID: outcome.DecisionID,
		PolicyID: outcome.PolicyID, PolicyHash: outcome.PolicyHash, PolicyLabel: outcome.PolicyLabel,
		Model:       outcome.Model,
		Channel:     outcome.Channel,
		Recommended: outcome.Recommended,
	}
	return req, nil
}

// buildDecisionInput assembles the scenario input: the configured task, the
// caller-visible model as the first preference (in enforce mode it is the
// caller's stated pick, in suggest mode the operator default), the
// whitelist-projected catalog as the restriction, and fresh quota materials
// per candidate.
func (m *Manager) buildDecisionInput(ctx context.Context, d config.DecisionConfig, preferredModel string) (decision.DecisionInput, error) {
	in := decision.DecisionInput{Task: d.Task}
	if preferredModel != "" {
		in.Preferences = &decision.Preferences{ModelOrder: []string{preferredModel}}
	}
	cat, err := m.policyCatalog(ctx)
	if err != nil {
		return in, err
	}
	allowed := m.cfg.Policy.AllowedModels
	for _, cand := range cat.Candidates {
		if cand.Status != decisionEnabledCandidate {
			continue
		}
		if len(allowed) > 0 && !slices.Contains(allowed, cand.ModelID) {
			continue
		}
		in.RestrictTo = append(in.RestrictTo, decision.Candidate{ModelID: cand.ModelID, Channel: cand.Channel})
	}
	// Quota materials come from the cached snapshot only, never a probe: a
	// decide that waited on agy would chain one slow dependency into another
	// on the start path. Without a trusted snapshot the input carries no
	// observations and the scenario's quota_unknown path applies.
	if snap, ok := m.CachedQuota(); ok {
		in.QuotaObservations = quotaObservationsFor(snap, cat, m.now(), m.quotaThresholds())
	}
	return in, nil
}

// quotaObservationsFor maps the snapshot's quota groups onto catalog
// candidates. Models the mapping heuristic cannot vouch for (see
// groupForModel: only gemini-family ids map to the one gemini group) send no
// observation; the scenario's quota_unknown path covers them.
func quotaObservationsFor(snap QuotaSnapshot, cat *decision.PolicyCatalog, now time.Time, th quotaThresholds) []decision.QuotaObservation {
	var out []decision.QuotaObservation
	for _, cand := range cat.Candidates {
		idx, ok := groupForModel(snap.Groups, cand.ModelID)
		if !ok {
			continue
		}
		gq := groupQuota(snap.Groups[idx], now, th)
		obs := decision.QuotaObservation{
			Candidate:  decision.Candidate{ModelID: cand.ModelID, Channel: cand.Channel},
			Status:     decision.StatusAvailable,
			Remaining:  gq.Remaining,
			Unit:       "fraction",
			ObservedAt: snap.CheckedAt.UnixMilli(),
			Source:     decision.SourceRequest,
		}
		if gq.Level == QuotaExhausted {
			obs.Status = decision.StatusExhausted
		}
		if !gq.Binding.ResetTime.IsZero() {
			obs.ResetAt = gq.Binding.ResetTime.UnixMilli()
		}
		out = append(out, obs)
	}
	return out
}

// policyCatalog returns the cached catalog, fetching it from inspect_policy
// when the cache has expired. A fetch failure surfaces as an error only once
// no cached copy is trusted; within the TTL the last good catalog answers,
// so one flapping read does not flip input building between restricted and
// unrestricted shapes.
func (m *Manager) policyCatalog(ctx context.Context) (*decision.PolicyCatalog, error) {
	m.decisionMu.Lock()
	defer m.decisionMu.Unlock()
	now := m.now()
	if m.decisionCatalog != nil && now.Before(m.decisionCatalogUntil) {
		return m.decisionCatalog, nil
	}
	cat, err := m.decisionClient.InspectPolicy(ctx)
	if err != nil {
		return nil, err
	}
	m.decisionCatalog = cat
	m.decisionCatalogUntil = now.Add(decisionCatalogTTL)
	return cat, nil
}

// decisionAgentID is the session-scoped identity every decide must carry.
// Decisions persist nothing across calls, so the scope serves the service's
// own audit: instance + a short cwd digest names the project a run serves,
// without sending a prompt or a full path beyond the host's own decision
// service.
func (m *Manager) decisionAgentID(req StartRequest) string {
	instance := m.cfg.InstanceID
	if instance == "" {
		instance = "local"
	}
	sum := sha256.Sum256([]byte(req.Cwd))
	return fmt.Sprintf("agy-mcp.%s.%s", instance, hex.EncodeToString(sum[:4]))
}
