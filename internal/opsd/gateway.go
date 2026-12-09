package opsd

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

// ScriptExecutor is the narrow execution interface for the registered script
// domain. It receives a registered immutable snapshot, never caller argv.
type ScriptExecutor interface {
	ExecuteScript(context.Context, RegisteredScript) (ScriptExecution, error)
}

type ScriptExecution struct {
	ExitCode int
	Evidence string
}

// ActionResult is the auditable response returned by a gateway execution. A
// rejected action has QueueSubmitted=false and no PREPARED ledger record.
type ActionResult struct {
	JobID          string     `json:"job_id"`
	ActionID       string     `json:"action_id,omitempty"`
	Action         string     `json:"action"`
	Outcome        JobOutcome `json:"outcome"`
	QueueSubmitted bool       `json:"queue_submitted"`
	Impact         Impact     `json:"impact,omitempty"`
	Evidence       string     `json:"evidence,omitempty"`
}

// Gateway is the W3 serial boundary. Graph validation, PREPARED WAL commit and
// host submission happen under one mutex. ctl terminal/retire handlers must
// use the same Gateway.Serial method so a graph change cannot land between
// validation and queue submission.
type Gateway struct {
	ledger  *Ledger
	graph   UnitGraph
	systemd SystemdExecutor
	scripts *ScriptRegistry
	serial  sync.Mutex
	// systemdUnits is the deployment's closed unit allowlist (the systemd
	// domain's authority boundary under worker self-service issuance). An
	// empty set refuses every unit: the domain is fail-closed until the
	// deployment names its units.
	systemdUnits map[string]bool
}

func NewGateway(ledger *Ledger, graph UnitGraph, systemd SystemdExecutor, scripts *ScriptRegistry, systemdUnits []string) (*Gateway, error) {
	if ledger == nil {
		return nil, fmt.Errorf("gateway ledger is required")
	}
	units := make(map[string]bool, len(systemdUnits))
	for _, unit := range systemdUnits {
		units[unit] = true
	}
	return &Gateway{ledger: ledger, graph: graph, systemd: systemd, scripts: scripts, systemdUnits: units}, nil
}

func (g *Gateway) Ledger() *Ledger { return g.ledger }

// WithSerial runs an operation at the same boundary used by action execution.
// It is intentionally exported for the server's terminal and retirement paths,
// not as a generic lock clients can hold across arbitrary work.
func (g *Gateway) WithSerial(fn func() error) error {
	g.serial.Lock()
	defer g.serial.Unlock()
	return fn()
}

func (g *Gateway) IssueSystemdTicket(jobID string, action SystemdAction, ttl time.Duration) (string, error) {
	g.serial.Lock()
	defer g.serial.Unlock()
	if err := action.Validate(); err != nil {
		return "", err
	}
	// The allowlist is checked at issuance too, not only at execution: a
	// unit outside the deployment's list should never have a ticket minted
	// for it, so the refusal is visible before any one-time state is spent.
	if !g.systemdUnits[action.Unit] {
		return "", fmt.Errorf("%w: unit %q is outside the deployment's systemd unit allowlist", ErrActionRejected, action.Unit)
	}
	return g.ledger.IssueTicket(jobID, action.Canonical(), ttl)
}

func (g *Gateway) IssueLegacyTicket(jobID, action string, ttl time.Duration) (string, error) {
	g.serial.Lock()
	defer g.serial.Unlock()
	return g.ledger.IssueTicket(jobID, action, ttl)
}

func (g *Gateway) IssueScriptTicket(jobID, name string, ttl time.Duration) (string, error) {
	g.serial.Lock()
	defer g.serial.Unlock()
	if g.scripts == nil {
		return "", fmt.Errorf("%w: script domain is disabled", ErrActionRejected)
	}
	if !safeID(name) {
		return "", fmt.Errorf("%w: invalid script name", ErrActionRejected)
	}
	if _, err := g.scripts.Lookup(name); err != nil {
		return "", err
	}
	return g.ledger.IssueTicket(jobID, "script/"+name, ttl)
}

func (g *Gateway) ExecuteSystemd(ctx context.Context, jobID, rawTicket string, action SystemdAction) (ActionResult, error) {
	result := ActionResult{JobID: jobID, Action: action.Canonical(), Outcome: OutcomeRejected}
	g.serial.Lock()
	defer g.serial.Unlock()
	if err := action.Validate(); err != nil {
		return result, g.reject(jobID, rawTicket, err)
	}
	if g.systemd == nil || g.graph == nil {
		return result, g.reject(jobID, rawTicket, ErrSystemdUnavailable)
	}
	// Defense in depth: the allowlist held at issuance is re-checked here so
	// the execution surface stays closed even if a future path mints tickets
	// without the gateway's issuer.
	if !g.systemdUnits[action.Unit] {
		return result, g.reject(jobID, rawTicket, fmt.Errorf("%w: unit %q is outside the deployment's systemd unit allowlist", ErrActionRejected, action.Unit))
	}
	impact, err := AnalyzeSystemdAction(ctx, g.graph, action)
	if err != nil {
		return result, g.reject(jobID, rawTicket, err)
	}
	lease, err := g.ledger.PrepareForJob(jobID, rawTicket, action.Canonical())
	if err != nil {
		return result, err
	}
	result.ActionID = lease.actionID
	result.Impact = impact
	execResult, execErr := g.systemd.ExecuteSystemd(ctx, action, impact)
	result.QueueSubmitted = execResult.QueueSubmitted
	result.Evidence = execResult.Evidence
	if execErr != nil {
		if execResult.QueueSubmitted {
			if err := lease.Unresolve(fmt.Sprintf("systemd executor lost after submission: %v", execErr)); err != nil {
				return result, err
			}
			result.Outcome = OutcomeUnresolved
			return result, nil
		}
		if err := lease.Cancel(fmt.Sprintf("systemd rejected before queue: %v", execErr)); err != nil {
			return result, err
		}
		result.Outcome = OutcomeRejected
		return result, nil
	}
	result.Outcome = ClassifySystemdJobResult(action.Kind, execResult.Result, execResult.Unit)
	switch result.Outcome {
	case OutcomeUnresolved:
		if err := lease.Unresolve(result.Evidence); err != nil {
			return result, err
		}
	case OutcomeSuccess, OutcomeFailed, OutcomeSkipped:
		if err := lease.CompleteOutcome(result.Outcome, result.Evidence); err != nil {
			return result, err
		}
	default:
		return result, fmt.Errorf("unexpected systemd outcome %q", result.Outcome)
	}
	return result, nil
}

func (g *Gateway) ExecuteScript(ctx context.Context, jobID, rawTicket, name string) (ActionResult, error) {
	result := ActionResult{JobID: jobID, Action: "script/" + name, Outcome: OutcomeRejected}
	g.serial.Lock()
	defer g.serial.Unlock()
	if g.scripts == nil {
		return result, g.reject(jobID, rawTicket, fmt.Errorf("%w: script domain is disabled", ErrActionRejected))
	}
	script, err := g.scripts.Lookup(name)
	if err != nil {
		return result, g.reject(jobID, rawTicket, err)
	}
	if err := g.scripts.CheckFresh(script); err != nil {
		return result, g.reject(jobID, rawTicket, err)
	}
	lease, err := g.ledger.PrepareForJob(jobID, rawTicket, "script/"+name)
	if err != nil {
		return result, err
	}
	result.ActionID = lease.actionID
	if g.scripts.runner == nil {
		if err := lease.Unresolve("script runner unavailable after PREPARED commit"); err != nil {
			return result, err
		}
		result.Outcome = OutcomeUnresolved
		return result, nil
	}
	execResult, execErr := g.scripts.runner.ExecuteScript(ctx, script)
	if execErr != nil {
		if err := lease.Unresolve(fmt.Sprintf("script executor lost: %v", execErr)); err != nil {
			return result, err
		}
		result.Outcome = OutcomeUnresolved
		result.Evidence = execErr.Error()
		return result, nil
	}
	result.QueueSubmitted = true
	result.Evidence = execResult.Evidence
	if execResult.ExitCode == 0 {
		result.Outcome = OutcomeSuccess
	} else {
		result.Outcome = OutcomeFailed
	}
	if err := lease.CompleteOutcome(result.Outcome, result.Evidence); err != nil {
		return result, err
	}
	return result, nil
}

func (g *Gateway) reject(jobID, rawTicket string, reason error) error {
	if rawTicket == "" {
		return reason
	}
	if err := g.ledger.RejectTicket(jobID, rawTicket, reason.Error()); err != nil {
		if errors.Is(err, ErrPersistence) {
			return err
		}
		return fmt.Errorf("%w: %v (record refusal: %v)", ErrActionRejected, reason, err)
	}
	return reason
}
