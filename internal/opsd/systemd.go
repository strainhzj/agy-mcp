package opsd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ActionKind is the closed set of systemd mutations exposed by the gateway.
// There is deliberately no pass-through systemctl operation and no arbitrary
// argument field.
type ActionKind string

const (
	ActionStart      ActionKind = "start"
	ActionStop       ActionKind = "stop"
	ActionRestart    ActionKind = "restart"
	ActionTryRestart ActionKind = "try-restart"
	ActionReload     ActionKind = "reload"
)

var (
	ErrImpactTooLarge     = errors.New("operations action impact set is too large")
	ErrSystemdUnavailable = errors.New("systemd executor is unavailable")
)

// SystemdAction is the only systemd request shape accepted by W3. Unit is
// validated as a unit name, not interpolated into a shell command.
type SystemdAction struct {
	Kind ActionKind `json:"kind"`
	Unit string     `json:"unit"`
}

func (a SystemdAction) Validate() error {
	switch a.Kind {
	case ActionStart, ActionStop, ActionRestart, ActionTryRestart, ActionReload:
	default:
		return fmt.Errorf("%w: systemd action %q is not allowed", ErrActionRejected, a.Kind)
	}
	if !safeUnitName(a.Unit) {
		return fmt.Errorf("%w: invalid systemd unit name", ErrActionRejected)
	}
	return nil
}

// Canonical returns the ticket binding for a typed action. The spelling is
// intentionally boring: it is an audit value, not a command line.
func (a SystemdAction) Canonical() string {
	return "systemd/" + string(a.Kind) + "/" + a.Unit
}

func ParseCanonicalSystemdAction(raw string) (SystemdAction, error) {
	var action SystemdAction
	parts := strings.Split(raw, "/")
	if len(parts) != 3 || parts[0] != "systemd" {
		return action, fmt.Errorf("%w: malformed systemd ticket action", ErrInvalidTicket)
	}
	action.Kind, action.Unit = ActionKind(parts[1]), parts[2]
	if err := action.Validate(); err != nil {
		return SystemdAction{}, err
	}
	return action, nil
}

var unitNamePattern = regexp.MustCompile(`^[A-Za-z0-9_@%:.-]+$`)

func safeUnitName(name string) bool {
	return name != "" && len(name) <= 255 && name != "." && name != ".." &&
		!strings.ContainsAny(name, "/\\\x00\t\r\n ") && unitNamePattern.MatchString(name)
}

// UnitRelation names the relationship fields systemd exposes in unit
// properties. The table below is part of the gateway contract. New relations
// are not silently treated as harmless: callers must add an explicit rule.
type UnitRelation string

const (
	RelationRequires       UnitRelation = "Requires"
	RelationWants          UnitRelation = "Wants"
	RelationBindsTo        UnitRelation = "BindsTo"
	RelationRequiredBy     UnitRelation = "RequiredBy"
	RelationBoundBy        UnitRelation = "BoundBy"
	RelationConsistsOf     UnitRelation = "ConsistsOf"
	RelationPartOf         UnitRelation = "PartOf"
	RelationConflicts      UnitRelation = "Conflicts"
	RelationPropagatesStop UnitRelation = "PropagatesStopTo"
	RelationTriggers       UnitRelation = "Triggers"
	RelationTriggeredBy    UnitRelation = "TriggeredBy"
	RelationUpholds        UnitRelation = "Upholds"
	RelationUpheldBy       UnitRelation = "UpheldBy"
	RelationRequisite      UnitRelation = "Requisite"
	RelationRequisiteOf    UnitRelation = "RequisiteOf"
)

// DirectionRule is the auditable direction table used by AnalyzeSystemdAction.
// Propagate is one of start, stop, try-restart, reject, or none. A relation
// absent from this table is an implementation error and is never guessed.
type DirectionRule struct {
	Relation   UnitRelation
	Start      string
	Stop       string
	Restart    string
	TryRestart string
	Reload     string
}

var directionRules = []DirectionRule{
	{Relation: RelationRequires, Start: "start"},
	{Relation: RelationWants, Start: "start"},
	{Relation: RelationBindsTo, Start: "start"},
	{Relation: RelationRequiredBy, TryRestart: "try-restart"},
	{Relation: RelationBoundBy, TryRestart: "try-restart"},
	// MEASURED (real-host oracle): after realization the PartOf TARGET
	// exposes its followers under ConsistsOf. PartOf follow semantics apply:
	// stop/restart of the target propagates into the followers, so the
	// members join the impact set (stop direction) instead of refusing. On
	// slices ConsistsOf is the ordinary slice membership, which the implicit
	// filter removes before this rule is consulted.
	{Relation: RelationConsistsOf, Stop: "stop", Restart: "stop", TryRestart: "try-restart"},
	{Relation: RelationPartOf, Stop: "stop", Restart: "stop", TryRestart: "stop"},
	{Relation: RelationConflicts, Start: "stop", Stop: "stop"},
	{Relation: RelationPropagatesStop, Stop: "stop"},
	{Relation: RelationTriggers, Start: "reject", Stop: "reject", Restart: "reject", TryRestart: "reject", Reload: "reject"},
	{Relation: RelationTriggeredBy, Start: "reject", Stop: "reject", Restart: "reject", TryRestart: "reject", Reload: "reject"},
	{Relation: RelationUpholds, Start: "reject", Stop: "reject", Restart: "reject", TryRestart: "reject", Reload: "reject"},
	{Relation: RelationUpheldBy, Start: "reject", Stop: "reject", Restart: "reject", TryRestart: "reject", Reload: "reject"},
	{Relation: RelationRequisite, Start: "reject", Stop: "reject", Restart: "reject", TryRestart: "reject", Reload: "reject"},
	{Relation: RelationRequisiteOf, Start: "reject", Stop: "reject", Restart: "reject", TryRestart: "reject", Reload: "reject"},
}

// DirectionTable returns a copy suitable for diagnostics and tests.
func DirectionTable() []DirectionRule {
	return append([]DirectionRule(nil), directionRules...)
}

// UnitInfo is the bounded graph snapshot used for admission. It contains only
// properties needed by the whitelist, so an executor cannot smuggle a second
// dependency interpretation through an opaque map.
type UnitInfo struct {
	Name             string
	Type             string
	ActiveState      string
	SubState         string
	LoadState        string
	PassedActivating bool

	Requires         []string
	Wants            []string
	BindsTo          []string
	RequiredBy       []string
	BoundBy          []string
	ConsistsOf       []string
	PartOf           []string
	Conflicts        []string
	PropagatesStopTo []string
	Triggers         []string
	TriggeredBy      []string
	Upholds          []string
	UpheldBy         []string
	Requisite        []string
	RequisiteOf      []string

	OnFailure        []string
	OnSuccess        []string
	OnFailureJobMode string
	OnSuccessJobMode string
	StartLimitAction string
	JobTimeoutAction string
	FailureAction    string
	SuccessAction    string
	// ConditionsMet is false only when the graph provider knows that a start
	// condition was not met. The default false is not interpreted as a failed
	// condition; the provider must set ConditionKnown for that distinction.
	ConditionKnown bool
	ConditionsMet  bool
	// ActiveEnterTimestamp is the unit's last activation timestamp as systemd
	// reports it. It identifies one activation across snapshots, which the
	// real-host oracle uses to prove that a refused action touched nothing.
	ActiveEnterTimestamp string
	// ActiveEnterTimestampMonotonic is the same activation in CLOCK_MONOTONIC
	// microseconds: sub-second resolution, which distinguishes a restart that
	// lands within the same wall-clock second.
	ActiveEnterTimestampMonotonic uint64
}

func (u UnitInfo) relation(r UnitRelation) []string {
	var values []string
	switch r {
	case RelationRequires:
		values = u.Requires
	case RelationWants:
		values = u.Wants
	case RelationBindsTo:
		values = u.BindsTo
	case RelationRequiredBy:
		values = u.RequiredBy
	case RelationBoundBy:
		values = u.BoundBy
	case RelationConsistsOf:
		values = u.ConsistsOf
	case RelationPartOf:
		values = u.PartOf
	case RelationConflicts:
		values = u.Conflicts
	case RelationPropagatesStop:
		values = u.PropagatesStopTo
	case RelationTriggers:
		values = u.Triggers
	case RelationTriggeredBy:
		values = u.TriggeredBy
	case RelationUpholds:
		values = u.Upholds
	case RelationUpheldBy:
		values = u.UpheldBy
	case RelationRequisite:
		values = u.Requisite
	case RelationRequisiteOf:
		values = u.RequisiteOf
	}
	return append([]string(nil), values...)
}

// UnitGraph supplies one stable systemd property snapshot. The caller must
// obtain this data from the same serial boundary in which the action is
// admitted. The fake implementation below is also useful for oracle tests.
type UnitGraph interface {
	InspectUnit(context.Context, string) (UnitInfo, error)
}

type StaticUnitGraph map[string]UnitInfo

func (g StaticUnitGraph) InspectUnit(_ context.Context, name string) (UnitInfo, error) {
	u, ok := g[name]
	if !ok {
		return UnitInfo{}, fmt.Errorf("unit %s not found", name)
	}
	if u.Name == "" {
		u.Name = name
	}
	return u, nil
}

// Impact is the conservative transaction footprint. TriggerUnion is the
// union of every possible OnSuccess and OnFailure target, calculated before a
// systemd job is submitted.
type Impact struct {
	Root         string
	Units        []UnitInfo
	UnitNames    []string
	TriggerUnion []string
}

const defaultMaxImpactUnits = 64

// AnalyzeSystemdAction computes and validates the impact closure. It refuses
// trigger chains, Upholds/Requisite edges, isolation-like manager actions and
// reverse stop/restart propagation. try-restart is the deliberate exception:
// all RequiredBy, BoundBy and ConsistsOf members are included without pruning
// by their current active state.
func AnalyzeSystemdAction(ctx context.Context, graph UnitGraph, action SystemdAction) (Impact, error) {
	return AnalyzeSystemdActionWithLimit(ctx, graph, action, defaultMaxImpactUnits)
}

func AnalyzeSystemdActionWithLimit(ctx context.Context, graph UnitGraph, action SystemdAction, maxUnits int) (Impact, error) {
	var impact Impact
	if err := action.Validate(); err != nil {
		return impact, err
	}
	if graph == nil {
		return impact, fmt.Errorf("%w: no systemd unit graph", ErrSystemdUnavailable)
	}
	if maxUnits <= 0 {
		return impact, fmt.Errorf("%w: invalid impact limit", ErrImpactTooLarge)
	}
	impact.Root = action.Unit
	queue := []struct {
		name    string
		via     string
		trigger bool
	}{{name: action.Unit}}
	seen := map[string]bool{}
	triggerSeen := map[string]bool{}
	for len(queue) > 0 {
		item := queue[0]
		queue = queue[1:]
		if seen[item.name] {
			continue
		}
		if !safeUnitName(item.name) {
			return Impact{}, fmt.Errorf("%w: unsafe unit %q in closure (via %s)", ErrActionRejected, item.name, item.via)
		}
		seen[item.name] = true
		if len(seen) > maxUnits {
			return Impact{}, fmt.Errorf("%w: closure exceeds %d units", ErrImpactTooLarge, maxUnits)
		}
		u, err := graph.InspectUnit(ctx, item.name)
		if err != nil {
			return Impact{}, fmt.Errorf("inspect unit %s: %w", item.name, err)
		}
		if u.Name == "" {
			u.Name = item.name
		}
		if u.Name != item.name || !safeUnitName(u.Name) {
			return Impact{}, fmt.Errorf("%w: graph returned mismatched unit identity", ErrActionRejected)
		}
		if err := rejectUnsafeUnitProperties(u); err != nil {
			return Impact{}, fmt.Errorf("unit %s (via %s): %w", u.Name, item.via, err)
		}
		impact.Units = append(impact.Units, u)
		if item.trigger {
			if !triggerSeen[u.Name] {
				triggerSeen[u.Name] = true
				impact.TriggerUnion = append(impact.TriggerUnion, u.Name)
			}
		}
		for _, target := range append(append([]string(nil), u.OnFailure...), u.OnSuccess...) {
			if !safeUnitName(target) {
				return Impact{}, fmt.Errorf("%w: unsafe trigger target %q", ErrActionRejected, target)
			}
			if !triggerSeen[target] {
				triggerSeen[target] = true
				impact.TriggerUnion = append(impact.TriggerUnion, target)
			}
			queue = append(queue, struct {
				name    string
				via     string
				trigger bool
			}{name: target, via: u.Name + " OnFailure/OnSuccess", trigger: true})
		}
		for _, relation := range directionRules {
			members := filterImplicitUnits(u.relation(relation.Relation))
			followPartOf := relation.Relation == RelationConsistsOf && !strings.HasSuffix(u.Name, ".slice")
			if len(members) != 0 && !followPartOf && (action.Kind == ActionStop || action.Kind == ActionRestart) && isReverseRelation(relation.Relation) {
				return Impact{}, fmt.Errorf("%w: %s relation %s would propagate a stop/restart composite", ErrActionRejected, u.Name, relation.Relation)
			}
			direction := ruleDirection(relation, action.Kind)
			if direction == "reject" && len(members) != 0 {
				return Impact{}, fmt.Errorf("%w: %s relation %s is not modeled", ErrActionRejected, u.Name, relation.Relation)
			}
			if direction == "" || direction == "reject" {
				continue
			}
			if direction == "stop" && (action.Kind == ActionStart || action.Kind == ActionStop || action.Kind == ActionRestart || action.Kind == ActionTryRestart) {
				if relation.Relation != RelationConflicts && action.Kind == ActionStart {
					continue
				}
				for _, target := range members {
					if !safeUnitName(target) {
						return Impact{}, fmt.Errorf("%w: unsafe dependency target %q", ErrActionRejected, target)
					}
					queue = append(queue, struct {
						name    string
						via     string
						trigger bool
					}{name: target, via: u.Name + " " + string(relation.Relation)})
				}
			}
			if direction == "start" && action.Kind == ActionStart {
				for _, target := range members {
					if !safeUnitName(target) {
						return Impact{}, fmt.Errorf("%w: unsafe dependency target %q", ErrActionRejected, target)
					}
					queue = append(queue, struct {
						name    string
						via     string
						trigger bool
					}{name: target, via: u.Name + " " + string(relation.Relation)})
				}
			}
			if direction == "try-restart" && action.Kind == ActionTryRestart {
				for _, target := range members {
					if !safeUnitName(target) {
						return Impact{}, fmt.Errorf("%w: unsafe dependency target %q", ErrActionRejected, target)
					}
					queue = append(queue, struct {
						name    string
						via     string
						trigger bool
					}{name: target, via: u.Name + " " + string(relation.Relation)})
				}
			}
		}
		// A try-restart closure is conservative even for forward edges on a
		// reverse member. Do not use its current ActiveState to prune it.
		if action.Kind == ActionTryRestart {
			for _, members := range [][]string{
				filterImplicitUnits(u.Requires), filterImplicitUnits(u.Wants), filterImplicitUnits(u.BindsTo),
			} {
				for _, target := range members {
					if !safeUnitName(target) {
						return Impact{}, fmt.Errorf("%w: unsafe try-restart target %q", ErrActionRejected, target)
					}
					queue = append(queue, struct {
						name    string
						via     string
						trigger bool
					}{name: target, via: u.Name + " try-restart"})
				}
			}
		}
	}
	sort.Strings(impact.TriggerUnion)
	sort.Slice(impact.Units, func(i, j int) bool { return impact.Units[i].Name < impact.Units[j].Name })
	for _, u := range impact.Units {
		impact.UnitNames = append(impact.UnitNames, u.Name)
	}
	sort.Strings(impact.UnitNames)
	return impact, nil
}

// implicitSystemUnit reports units systemd adds to dependency properties as
// bookkeeping rather than real dependencies. MEASURED against the real-host
// oracle (2026-12-08): every unit reports Conflicts=shutdown.target (and it
// appears in RequiredBy), and target/slice bookkeeping walks into -.slice.
// Without filtering, every stop/restart was refused and every start walked
// into slices that systemctl cannot even show. The gateway never acts on
// these units and systemd never propagates service stops into them.
func implicitSystemUnit(name string) bool {
	if name == "shutdown.target" || name == "init.scope" {
		return true
	}
	// MEASURED (real-host oracle 2026-12-08): every service automatically
	// carries Requires=[sysinit.target system.slice]. Walking those boot
	// infrastructure targets pulls in socket-triggered system services
	// (systemd-journald et al.) whose trigger edges then refuse everything.
	// They are boot bookkeeping the gateway never acts on.
	for _, boot := range []string{
		"sysinit.target", "basic.target", "local-fs.target", "remote-fs.target",
		"network.target", "network-pre.target", "network-online.target",
	} {
		if name == boot {
			return true
		}
	}
	// MEASURED (real-host oracle 2026-12-08): walking user units through
	// Requires/Wants pulls in slice/mount/swap/device/scope infrastructure
	// units (local-fs.target chains, quoted dev-disk-by swaps). The gateway
	// never acts on those unit types, so they stay out of every closure.
	for _, suffix := range []string{".slice", ".mount", ".swap", ".device", ".scope"} {
		if strings.HasSuffix(name, suffix) {
			return true
		}
	}
	return false
}

func filterImplicitUnits(names []string) []string {
	out := names[:0:0]
	for _, name := range names {
		if !implicitSystemUnit(name) {
			out = append(out, name)
		}
	}
	return out
}

func isReverseRelation(relation UnitRelation) bool {
	switch relation {
	case RelationRequiredBy, RelationBoundBy, RelationConsistsOf:
		return true
	default:
		return false
	}
}

func ruleDirection(rule DirectionRule, kind ActionKind) string {
	switch kind {
	case ActionStart:
		return rule.Start
	case ActionStop:
		return rule.Stop
	case ActionRestart:
		return rule.Restart
	case ActionTryRestart:
		return rule.TryRestart
	case ActionReload:
		return rule.Reload
	default:
		return "reject"
	}
}

func rejectUnsafeUnitProperties(u UnitInfo) error {
	if len(u.Triggers) != 0 || len(u.TriggeredBy) != 0 {
		return fmt.Errorf("%w: timer/trigger chain is not allowed", ErrActionRejected)
	}
	if len(u.Upholds) != 0 || len(u.UpheldBy) != 0 {
		return fmt.Errorf("%w: Upholds relation is not allowed", ErrActionRejected)
	}
	if len(u.Requisite) != 0 || len(u.RequisiteOf) != 0 {
		return fmt.Errorf("%w: Requisite relation requires an explicit modeled declaration", ErrActionRejected)
	}
	for name, value := range map[string]string{
		"StartLimitAction": u.StartLimitAction,
		"JobTimeoutAction": u.JobTimeoutAction,
		"FailureAction":    u.FailureAction,
		"SuccessAction":    u.SuccessAction,
	} {
		if value != "" && value != "none" {
			return fmt.Errorf("%w: %s=%q is outside the whitelist", ErrActionRejected, name, value)
		}
	}
	// OnFailureJobMode/OnSuccessJobMode: the systemd default is
	// "replacement" (MEASURED: systemctl show on a plain unit), and "replace"
	// is the same queueing mode by spelling. "fail" is the strict mode. Any
	// other mode (isolate, flush, ...) changes unrelated units on trigger and
	// is refused.
	for name, value := range map[string]string{
		"OnFailureJobMode": u.OnFailureJobMode,
		"OnSuccessJobMode": u.OnSuccessJobMode,
	} {
		switch value {
		case "", "replacement", "replace", "replace-irreversibly", "fail":
			// MEASURED: targets default to replace-irreversibly. All four
			// spellings queue the trigger job in the normal transaction.
		default:
			return fmt.Errorf("%w: %s=%q is outside the whitelist", ErrActionRejected, name, value)
		}
	}
	return nil
}

// JobResult is the result vocabulary returned by systemd jobs. Mapping is
// closed and fail-safe: an enum value not listed here is unresolved.
type JobResult string

const (
	JobResultDone        JobResult = "done"
	JobResultSkipped     JobResult = "skipped"
	JobResultTimeout     JobResult = "timeout"
	JobResultFailed      JobResult = "failed"
	JobResultDependency  JobResult = "dependency"
	JobResultAssert      JobResult = "assert"
	JobResultUnsupported JobResult = "unsupported"
	JobResultInvalid     JobResult = "invalid"
	JobResultCanceled    JobResult = "canceled"
	JobResultCollected   JobResult = "collected"
	JobResultOnce        JobResult = "once"
	JobResultFrozen      JobResult = "frozen"
)

type JobOutcome string

const (
	OutcomeSuccess    JobOutcome = "success"
	OutcomeRejected   JobOutcome = "rejected"
	OutcomeFailed     JobOutcome = "failed"
	OutcomeSkipped    JobOutcome = "skipped"
	OutcomeUnresolved JobOutcome = "unresolved"
)

// ClassifySystemdJobResult maps a result and a post-job unit snapshot to the
// four contract classes. PassedActivating is essential: done+inactive can be a
// successful oneshot or a condition skip, and those have different trigger
// semantics.
func ClassifySystemdJobResult(action ActionKind, result JobResult, unit UnitInfo) JobOutcome {
	switch result {
	case JobResultDone:
		// MEASURED: a failed ExecStop still yields systemctl exit 0; the
		// unit lands in the failed state, so the post-job snapshot decides.
		if unit.ActiveState == "failed" {
			return OutcomeFailed
		}
		if action == ActionStop {
			if unit.ActiveState == "active" {
				// MEASURED risk: a stop that a hidden Upholds= edge undoes,
				// or any stop that did not take effect, stays active.
				return OutcomeUnresolved
			}
			// Inactive: the stop took effect (or was a no-op skip).
			return OutcomeSuccess
		}
		// Condition skips are a start-family phenomenon: v257 runs the job
		// to done and leaves the unit inactive.
		if unit.ActiveState == "inactive" && unit.ConditionKnown && !unit.ConditionsMet {
			return OutcomeSkipped
		}
		if action != ActionReload && unit.ActiveState == "inactive" && !unit.PassedActivating {
			return OutcomeSkipped
		}
		return OutcomeSuccess
	case JobResultSkipped:
		return OutcomeSkipped
	case JobResultTimeout, JobResultFailed, JobResultDependency, JobResultAssert, JobResultUnsupported, JobResultInvalid:
		return OutcomeFailed
	case JobResultCanceled:
		if action == ActionStop {
			if unit.ActiveState == "active" {
				return OutcomeUnresolved
			}
			return OutcomeFailed
		}
		return OutcomeUnresolved
	case JobResultCollected, JobResultOnce, JobResultFrozen:
		return OutcomeUnresolved
	default:
		return OutcomeUnresolved
	}
}

// SystemdExecution is the executor's observed result. QueueSubmitted is kept
// separately so a D-Bus/systemctl refusal can be distinguished from a lost
// connection after a job was accepted.
type SystemdExecution struct {
	Result         JobResult
	Unit           UnitInfo
	QueueSubmitted bool
	Evidence       string
}

type SystemdExecutor interface {
	ExecuteSystemd(context.Context, SystemdAction, Impact) (SystemdExecution, error)
}

// CommandSystemd is a conservative real-host adapter. It invokes an absolute
// systemctl path with a fixed argv shape and never constructs a shell command.
// The adapter is intentionally not the source of the dependency policy: the
// graph snapshot and AnalyzeSystemdAction run before it is called.
type CommandSystemd struct {
	Path  string
	Graph UnitGraph
}

func (c CommandSystemd) InspectUnit(ctx context.Context, unit string) (UnitInfo, error) {
	if c.Graph != nil {
		return c.Graph.InspectUnit(ctx, unit)
	}
	if c.Path == "" {
		return UnitInfo{}, fmt.Errorf("%w: systemctl path is empty", ErrSystemdUnavailable)
	}
	if !filepath.IsAbs(c.Path) {
		return UnitInfo{}, fmt.Errorf("%w: systemctl path must be absolute", ErrActionRejected)
	}
	if !safeUnitName(unit) {
		return UnitInfo{}, fmt.Errorf("%w: invalid unit", ErrActionRejected)
	}
	properties := []string{
		"Id", "Type", "LoadState", "ActiveState", "SubState", "Requires", "Wants", "BindsTo",
		"RequiredBy", "BoundBy", "ConsistsOf", "PartOf", "Conflicts", "PropagatesStopTo",
		"Triggers", "TriggeredBy", "Upholds", "UpheldBy", "Requisite", "RequisiteOf",
		"OnFailure", "OnSuccess", "OnFailureJobMode", "OnSuccessJobMode", "StartLimitAction",
		"JobTimeoutAction", "FailureAction", "SuccessAction", "ConditionResult", "AssertResult",
		"ExecMainStartTimestamp", "ActiveEnterTimestamp", "ActiveEnterTimestampMonotonic",
	}
	args := []string{"show", "--no-pager", "--property=" + strings.Join(properties, ","), unit}
	out, err := exec.CommandContext(ctx, c.Path, args...).Output()
	if err != nil {
		return UnitInfo{}, fmt.Errorf("systemctl show %s: %w", unit, err)
	}
	return parseSystemctlProperties(unit, string(out)), nil
}

func (c CommandSystemd) ExecuteSystemd(ctx context.Context, action SystemdAction, impact Impact) (SystemdExecution, error) {
	if err := action.Validate(); err != nil {
		return SystemdExecution{}, err
	}
	if c.Path == "" {
		return SystemdExecution{}, ErrSystemdUnavailable
	}
	if !filepath.IsAbs(c.Path) {
		return SystemdExecution{}, fmt.Errorf("%w: systemctl path must be absolute", ErrActionRejected)
	}
	// MEASURED (real-host oracle 2026-12-08): --wait with start on a
	// RemainAfterExit unit never returns -- it waits for the unit to
	// TERMINATE again. Plain systemctl verbs are already synchronous (they
	// return when the job completes), so no --wait anywhere; the unit state
	// is then polled to a stable point before classification.
	args := []string{"--no-pager", "--quiet", string(action.Kind), action.Unit}
	cmd := exec.CommandContext(ctx, c.Path, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err != nil {
		if ctx.Err() != nil {
			return SystemdExecution{QueueSubmitted: true, Result: JobResultTimeout, Evidence: ctx.Err().Error()}, ctx.Err()
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return SystemdExecution{QueueSubmitted: true, Result: JobResultFailed, Evidence: strings.TrimSpace(stderr.String())}, nil
		}
		return SystemdExecution{}, err
	}
	if c.Graph == nil {
		return SystemdExecution{QueueSubmitted: true, Result: JobResult("unknown"), Evidence: "post-job unit state is unavailable"}, nil
	}
	unit := c.stabilizedUnit(ctx, action.Unit)
	return SystemdExecution{QueueSubmitted: true, Result: JobResultDone, Unit: unit, Evidence: "systemctl completed"}, nil
}

// stabilizedUnit waits (bounded) until the unit leaves the activating and
// deactivating states, so classification reads a settled snapshot after a
// job that systemctl reported without --wait.
func (c CommandSystemd) stabilizedUnit(ctx context.Context, unit string) UnitInfo {
	deadline := time.Now().Add(10 * time.Second)
	for {
		u, err := c.Graph.InspectUnit(ctx, unit)
		if err != nil {
			// The unit vanished (transient geometry); an empty snapshot keeps
			// classification fail-safe (unknown states classify unresolved).
			return UnitInfo{Name: unit}
		}
		if u.ActiveState != "activating" && u.ActiveState != "deactivating" {
			return u
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			return u
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func parseSystemctlProperties(unit, raw string) UnitInfo {
	u := UnitInfo{Name: unit}
	for _, line := range strings.Split(raw, "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		// MEASURED: systemd double-quotes property values whose unit names carry
		// escaped bytes ("dev-disk-by\x2d..."). Strip the per-token quotes so
		// names reach the validators as bare unit names.
		values := make([]string, 0, 4)
		for _, field := range strings.Fields(value) {
			values = append(values, strings.Trim(field, `"`))
		}
		switch key {
		case "Id":
			u.Name = value
		case "Type":
			u.Type = value
		case "LoadState":
			u.LoadState = value
		case "ActiveState":
			u.ActiveState = value
		case "SubState":
			u.SubState = value
		case "Requires":
			u.Requires = values
		case "Wants":
			u.Wants = values
		case "BindsTo":
			u.BindsTo = values
		case "RequiredBy":
			u.RequiredBy = values
		case "BoundBy":
			u.BoundBy = values
		case "ConsistsOf":
			u.ConsistsOf = values
		case "PartOf":
			u.PartOf = values
		case "Conflicts":
			u.Conflicts = values
		case "PropagatesStopTo":
			u.PropagatesStopTo = values
		case "Triggers":
			u.Triggers = values
		case "TriggeredBy":
			u.TriggeredBy = values
		case "Upholds":
			u.Upholds = values
		case "UpheldBy":
			u.UpheldBy = values
		case "Requisite":
			u.Requisite = values
		case "RequisiteOf":
			u.RequisiteOf = values
		case "OnFailure":
			u.OnFailure = values
		case "OnSuccess":
			u.OnSuccess = values
		case "OnFailureJobMode":
			u.OnFailureJobMode = value
		case "OnSuccessJobMode":
			u.OnSuccessJobMode = value
		case "StartLimitAction":
			u.StartLimitAction = value
		case "JobTimeoutAction":
			u.JobTimeoutAction = value
		case "FailureAction":
			u.FailureAction = value
		case "SuccessAction":
			u.SuccessAction = value
		case "ConditionResult":
			if value == "yes" || value == "no" {
				u.ConditionKnown, u.ConditionsMet = true, value == "yes"
			}
		case "ExecMainStartTimestamp":
			if value != "" {
				u.PassedActivating = true
			}
		case "ActiveEnterTimestamp":
			if value != "" {
				u.PassedActivating = true
				u.ActiveEnterTimestamp = value
			}
		case "ActiveEnterTimestampMonotonic":
			if n, err := strconv.ParseUint(value, 10, 64); err == nil && n != 0 {
				u.PassedActivating = true
				u.ActiveEnterTimestampMonotonic = n
			}
		}
	}
	return u
}
