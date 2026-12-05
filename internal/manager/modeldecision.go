// Model-decision routing: the manager's side of AGY_MCP_MODEL_DECISION (the
// configuration lives in internal/config). The decide itself runs in StartJob
// AFTER the idempotency claim (see decideAndCheck): a replay must not pay a
// decision call, and a decision outage in refuse mode must never block the
// replay of an existing job — the same ordering rule that keeps
// checkPriority and the binary check after the claim. normalizeRequest only
// marks which requests will be decided (StartRequest.deferModelCheck),
// records the one no-network outcome (suggest with a caller-pinned model),
// and snapshots the caller-visible model for requestKey
// (StartRequest.keyModel), so a decision (and a retry's re-decision) never
// changes a run's identity.
//
// Every failure that reaches meta.json or an MCP response is sanitized: the
// caller sees a failure class from the decision package (no endpoint URLs,
// no token-file paths, no remote response text), while the full detail goes
// to the server log here.
package manager

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"slices"
	"time"

	"github.com/tphakala/agy-mcp/v2/internal/config"
	"github.com/tphakala/agy-mcp/v2/internal/decision"
	"github.com/tphakala/agy-mcp/v2/internal/jobstore"
)

// decisionSkippedExplicit is the Degraded reason recorded when suggest mode
// left a caller-pinned model in place. It is not a failure: it says why no
// decision was consulted, so the audit trail can tell a skipped decision
// from a degraded one.
const decisionSkippedExplicit = "skipped: the caller pinned the model (suggest mode)"

// decisionCatalogTTL bounds how long the cached policy catalog feeds input
// building. It matches the quota snapshot floor (usageSnapshotFloor) so the
// materials and the restriction age together. A stale catalog only costs the
// next decide its client-side pre-filtering; the whitelist itself is
// re-checked on the resolved model by CheckModelAllowed, so no catalog,
// stale or missing, can let a disallowed model through.
const decisionCatalogTTL = 10 * time.Minute

// decisionCatalogBackoff remembers a failed catalog fetch for this long, so
// a broken decision service is not re-fetched on every concurrent or
// subsequent start (mirrors the usage probe's failure backoff).
const decisionCatalogBackoff = 30 * time.Second

// decisionEnabledCandidate is a catalog entry's status string that admits it
// into the restriction (inspect_policy reports status "enabled"; anything
// else, present or future, is treated as not offered).
const decisionEnabledCandidate = "enabled"

// noWhitelistedCandidateReason is the sanitized reason for a policy whose
// candidates the whitelist does not admit at all: a decide would be archived
// for nothing, so the caller goes straight to its failure semantics.
const noWhitelistedCandidateReason = "no whitelisted candidate in the policy catalog"

// whitelistMismatchReason is the sanitized reason for a decision whose whole
// ranking sits outside a configured whitelist. The recommendation id is
// service data, safe to name; the topology is not involved.
const whitelistMismatchReason = "no ranked model within this server's model whitelist"

// noUsableModelReason is the whitelist-neutral variant for servers without a
// whitelist: same outcome, without accusing a whitelist that does not exist.
const noUsableModelReason = "the decision produced no usable model"

// decideAndCheck is the StartJob post-claim hook for a genuinely new job:
// decide the model, then enforce the whitelist on the model that will
// actually run (the decision's pick, or the degraded fallback — which may be
// empty when no default is configured, and must then be refused exactly as
// the pre-routing build refused it). Callers that hit the idempotency claim
// never reach it, so a replay neither pays a decide call nor fails because
// the decision service is down.
func (m *Manager) decideAndCheck(req StartRequest) (StartRequest, error) {
	req, err := m.applyModelDecision(req)
	if err != nil {
		return StartRequest{}, err
	}
	if err := m.cfg.Policy.CheckModelAllowed(req.Model); err != nil {
		return StartRequest{}, err
	}
	return req, nil
}

// applyModelDecision consults the decision service for the requests
// normalizeRequest marked (StartRequest.deferModelCheck) and applies the
// outcome under the configured failure semantics: degraded falls back to the
// pre-decision model with the sanitized reason recorded, refuse fails the
// start. The whole exchange is bounded by one context so a slow policy can
// never stretch a start beyond the configured budget.
func (m *Manager) applyModelDecision(req StartRequest) (StartRequest, error) {
	d := m.cfg.Decision
	if !d.Enabled() {
		// Routing off: the pre-decision model is final (and was fully checked
		// in normalize). No record, no network, no failure semantics.
		return req, nil
	}
	timeout := d.Timeout
	if timeout <= 0 {
		// A Config built by hand (tests) without a resolved timeout must not
		// produce an instantly-expired context.
		timeout = config.DefaultDecisionTimeout
	}
	if m.decisionClient == nil {
		// An enabled-but-clientless Manager is a construction error (New
		// builds the client whenever routing is enabled); classify it like
		// any other decision failure so the configured semantics decide.
		return m.decisionFailure(req, d, "decision routing enabled but no client was built",
			errors.New("decisionClient is nil with routing enabled"))
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	in, admissible, inErr := m.buildDecisionInput(ctx, d, req.modelExplicit, req.modelForKey())
	var outcome *decision.Outcome
	var reason string
	switch {
	case inErr != nil:
		// Catalog unavailable: the decide still runs, unrestricted; the
		// whitelist filter on its answer plus CheckModelAllowed keep it
		// safe. Recorded separately from a decide failure so operations can
		// tell a catalog outage from a decision outage.
		reason = m.decisionReason("policy catalog unavailable", inErr)
	case !admissible:
		// The whitelist admits nothing the policy offers: a decide would be
		// archived for nothing, so go straight to the failure semantics.
		reason = noWhitelistedCandidateReason
	default:
		var decideErr error
		outcome, decideErr = m.decisionClient.Decide(ctx, in, m.cfg.Policy.AllowedModels, m.decisionAgentID(req))
		if decideErr != nil {
			reason = m.decisionReason("decide failed", decideErr)
		} else if outcome.Model == "" {
			if len(m.cfg.Policy.AllowedModels) > 0 {
				reason = whitelistMismatchReason
			} else {
				reason = noUsableModelReason
			}
		} else {
			selected := modelID(outcome.Model)
			req.Model = selected
			req.decision = &jobstore.DecisionRecord{
				Mode: d.Mode, DecisionID: outcome.DecisionID,
				PolicyID: outcome.PolicyID, PolicyHash: outcome.PolicyHash, PolicyLabel: outcome.PolicyLabel,
				Model:       selected,
				Channel:     outcome.Channel,
				Recommended: outcome.Recommended,
			}
			return req, nil
		}
	}
	if d.RefuseOnFailure() {
		return StartRequest{}, fmt.Errorf("model decision failed: %s", reason)
	}
	rec := &jobstore.DecisionRecord{Mode: d.Mode, PolicyID: d.PolicyID, Degraded: reason}
	if outcome != nil {
		rec.DecisionID = outcome.DecisionID
		rec.PolicyID = outcome.PolicyID
		rec.PolicyHash = outcome.PolicyHash
		rec.PolicyLabel = outcome.PolicyLabel
		rec.Recommended = outcome.Recommended
	}
	req.decision = rec
	return req, nil
}

// decisionReason logs the full failure (endpoints, paths, remote text: the
// server's own log is the right place for it) and returns the sanitized
// class the caller-facing surfaces carry.
func (m *Manager) decisionReason(what string, err error) string {
	log.Printf("agy-mcp: model decision %s: %v", what, err)
	var de *decision.Error
	if errors.As(err, &de) {
		return de.Error()
	}
	return what
}

// decisionFailure is the shared degraded/refuse exit for failures without a
// decision outcome. detail (optional) is logged in full; reason is the
// sanitized caller-facing class.
func (m *Manager) decisionFailure(req StartRequest, d config.DecisionConfig, reason string, detail error) (StartRequest, error) {
	if detail != nil {
		log.Printf("agy-mcp: model decision failed: %v", detail)
	}
	if d.RefuseOnFailure() {
		return StartRequest{}, fmt.Errorf("model decision failed: %s", reason)
	}
	req.decision = &jobstore.DecisionRecord{Mode: d.Mode, PolicyID: d.PolicyID, Degraded: reason}
	return req, nil
}

// buildDecisionInput assembles the scenario input: the configured task, the
// caller-pinned model as the first preference (enforce mode only; the
// operator's DefaultModel is deliberately not a preference, or it would bias
// every omitted-model decision toward the degraded fallback), the
// whitelist-projected catalog as the restriction, and fresh quota materials
// per admissible candidate. The bool reports whether the policy offered
// anything the whitelist admits: when it did not, a decide would be archived
// for nothing and the caller short-circuits to its failure semantics.
func (m *Manager) buildDecisionInput(ctx context.Context, d config.DecisionConfig, explicit bool, preferredModel string) (decision.DecisionInput, bool, error) {
	in := decision.DecisionInput{Task: d.Task}
	if explicit && preferredModel != "" {
		in.Preferences = &decision.Preferences{ModelOrder: []string{preferredModel}}
	}
	cat, err := m.policyCatalog(ctx)
	if err != nil {
		// Catalog unavailable: the decide still runs, unrestricted; the
		// whitelist filter on its answer plus CheckModelAllowed keep it
		// safe. Admissible stays true so the decide happens.
		return in, true, err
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
	admissible := !(len(cat.Candidates) > 0 && len(allowed) > 0 && len(in.RestrictTo) == 0)
	// Quota materials come from the cached snapshot only, never a probe: a
	// decide that waited on agy would chain one slow dependency into another
	// on the start path. Without a trusted snapshot the input carries no
	// observations and the scenario's quota_unknown path applies.
	if snap, ok := m.CachedQuota(); ok {
		in.QuotaObservations = quotaObservationsFor(snap, cat, m.now(), m.quotaThresholds(), in.RestrictTo)
	}
	return in, admissible, nil
}

// quotaObservationsFor maps the snapshot's quota groups onto the admissible
// candidates (the restriction's members: enabled and whitelisted). Models
// the mapping heuristic cannot vouch for (see groupForModel: only
// gemini-family ids map to the one gemini group) send no observation; the
// scenario's quota_unknown path covers them.
func quotaObservationsFor(snap QuotaSnapshot, cat *decision.PolicyCatalog, now time.Time, th quotaThresholds, restrict []decision.Candidate) []decision.QuotaObservation {
	admitted := make(map[string]string, len(restrict))
	for _, c := range restrict {
		admitted[c.ModelID] = c.Channel
	}
	var out []decision.QuotaObservation
	for _, cand := range cat.Candidates {
		channel, ok := admitted[cand.ModelID]
		if !ok {
			continue
		}
		idx, ok := groupForModel(snap.Groups, cand.ModelID)
		if !ok {
			continue
		}
		gq := groupQuota(snap.Groups[idx], now, th)
		obs := decision.QuotaObservation{
			Candidate:  decision.Candidate{ModelID: cand.ModelID, Channel: channel},
			Status:     decision.StatusAvailable,
			Remaining:  gq.Remaining,
			Unit:       "fraction",
			ObservedAt: snap.CheckedAt.UnixMilli(),
			Source:     decision.SourceRequest,
		}
		if gq.Level == QuotaExhausted {
			obs.Status = decision.StatusExhausted
		}
		// A window whose reset time has passed already counts as full;
		// sending the past stamp next to remaining 1 would contradict itself.
		if gq.Binding.ResetTime.After(now) {
			obs.ResetAt = gq.Binding.ResetTime.UnixMilli()
		}
		out = append(out, obs)
	}
	return out
}

// decisionCatalogFlight is one in-progress catalog fetch that concurrent
// callers share (mirrors quotaFlight: the lock never spans the network).
type decisionCatalogFlight struct {
	done chan struct{}
	cat  *decision.PolicyCatalog
	err  error
}

// policyCatalog returns the cached catalog, fetching it from inspect_policy
// when the cache has expired. Concurrent callers join one fetch; a failed
// fetch is remembered for the backoff window so a broken decision service is
// not re-fetched per start, and within that window the last error answers
// immediately.
func (m *Manager) policyCatalog(ctx context.Context) (*decision.PolicyCatalog, error) {
	m.decisionMu.Lock()
	now := m.now()
	if m.decisionCatalog != nil && now.Before(m.decisionCatalogUntil) {
		c := m.decisionCatalog
		m.decisionMu.Unlock()
		return c, nil
	}
	if m.catalogErr != nil && now.Sub(m.catalogErrAt) < decisionCatalogBackoff {
		err := m.catalogErr
		m.decisionMu.Unlock()
		return nil, err
	}
	if m.catalogInflight != nil {
		f := m.catalogInflight
		m.decisionMu.Unlock()
		select {
		case <-f.done:
			return f.cat, f.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	f := &decisionCatalogFlight{done: make(chan struct{})}
	m.catalogInflight = f
	m.decisionMu.Unlock()
	cat, err := m.decisionClient.InspectPolicy(ctx)
	m.decisionMu.Lock()
	if err == nil {
		m.decisionCatalog = cat
		m.decisionCatalogUntil = m.now().Add(decisionCatalogTTL)
		m.catalogErr = nil
	} else {
		m.catalogErr = err
		m.catalogErrAt = m.now()
	}
	m.catalogInflight = nil
	m.decisionMu.Unlock()
	close(f.done)
	f.cat, f.err = cat, err
	return cat, err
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
