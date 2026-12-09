//go:build linux || darwin

package opsd

import (
	"context"
	"strings"
	"testing"
	"time"
)

type countingSystemd struct {
	calls  int
	result SystemdExecution
	err    error
}

func (f *countingSystemd) ExecuteSystemd(_ context.Context, _ SystemdAction, _ Impact) (SystemdExecution, error) {
	f.calls++
	return f.result, f.err
}

func TestDirectionTableCoversDesignRelations(t *testing.T) {
	seen := map[UnitRelation]bool{}
	for _, rule := range DirectionTable() {
		seen[rule.Relation] = true
	}
	for _, relation := range []UnitRelation{
		RelationRequires, RelationWants, RelationBindsTo, RelationRequiredBy,
		RelationBoundBy, RelationConsistsOf, RelationPartOf, RelationConflicts,
		RelationPropagatesStop, RelationTriggers, RelationUpholds, RelationRequisite,
	} {
		if !seen[relation] {
			t.Fatalf("direction table omitted %s", relation)
		}
	}
}

func TestTryRestartUsesConservativeReverseAndForwardClosure(t *testing.T) {
	graph := StaticUnitGraph{
		"root.service":      {Name: "root.service", ActiveState: "inactive", RequiredBy: []string{"dependent.service"}},
		"dependent.service": {Name: "dependent.service", ActiveState: "active", Wants: []string{"side.service"}},
		"side.service":      {Name: "side.service", ActiveState: "inactive"},
	}
	impact, err := AnalyzeSystemdAction(context.Background(), graph, SystemdAction{Kind: ActionTryRestart, Unit: "root.service"})
	if err != nil {
		t.Fatal(err)
	}
	if len(impact.UnitNames) != 3 {
		t.Fatalf("impact = %v, want root, reverse member and forward member", impact.UnitNames)
	}
	for _, name := range []string{"root.service", "dependent.service", "side.service"} {
		if !contains(impact.UnitNames, name) {
			t.Fatalf("impact omitted %s: %v", name, impact.UnitNames)
		}
	}
}

func TestStopAndRestartReversePropagationAreRejectedBeforeQueue(t *testing.T) {
	for _, kind := range []ActionKind{ActionStop, ActionRestart} {
		t.Run(string(kind), func(t *testing.T) {
			graph := StaticUnitGraph{
				"root.service":      {Name: "root.service", RequiredBy: []string{"dependent.service"}},
				"dependent.service": {Name: "dependent.service"},
			}
			if _, err := AnalyzeSystemdAction(context.Background(), graph, SystemdAction{Kind: kind, Unit: "root.service"}); err == nil || !strings.Contains(err.Error(), "propagate") {
				t.Fatalf("analysis error = %v", err)
			}
		})
	}
}

func TestForbiddenDependencyClassesReject(t *testing.T) {
	cases := []struct {
		name string
		unit UnitInfo
	}{
		{name: "timer", unit: UnitInfo{Name: "a.service", Triggers: []string{"a.timer"}}},
		{name: "upholds", unit: UnitInfo{Name: "a.service", Upholds: []string{"b.service"}}},
		{name: "requisite", unit: UnitInfo{Name: "a.service", Requisite: []string{"b.service"}}},
		{name: "start-limit", unit: UnitInfo{Name: "a.service", StartLimitAction: "reboot"}},
		{name: "isolate-mode", unit: UnitInfo{Name: "a.service", OnSuccessJobMode: "isolate"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := AnalyzeSystemdAction(context.Background(), StaticUnitGraph{"a.service": tc.unit}, SystemdAction{Kind: ActionStart, Unit: "a.service"})
			if err == nil || !strings.Contains(err.Error(), "rejected") {
				t.Fatalf("error = %v", err)
			}
		})
	}
}

func TestSystemdResultMappingIsFailSafe(t *testing.T) {
	cases := []struct {
		name   string
		action ActionKind
		result JobResult
		unit   UnitInfo
		want   JobOutcome
	}{
		{name: "oneshot success", action: ActionStart, result: JobResultDone, unit: UnitInfo{ActiveState: "inactive", PassedActivating: true}, want: OutcomeSuccess},
		{name: "try restart inactive skip", action: ActionTryRestart, result: JobResultDone, unit: UnitInfo{ActiveState: "inactive"}, want: OutcomeSkipped},
		{name: "condition skip", action: ActionStart, result: JobResultDone, unit: UnitInfo{ActiveState: "inactive", ConditionKnown: true, ConditionsMet: false}, want: OutcomeSkipped},
		{name: "real skipped", action: ActionStart, result: JobResultSkipped, unit: UnitInfo{}, want: OutcomeSkipped},
		{name: "assert failure", action: ActionStart, result: JobResultAssert, unit: UnitInfo{ActiveState: "inactive"}, want: OutcomeFailed},
		{name: "cancelled active stop", action: ActionStop, result: JobResultCanceled, unit: UnitInfo{ActiveState: "active"}, want: OutcomeUnresolved},
		{name: "cancelled inactive stop", action: ActionStop, result: JobResultCanceled, unit: UnitInfo{ActiveState: "inactive"}, want: OutcomeFailed},
		{name: "cancelled start", action: ActionStart, result: JobResultCanceled, unit: UnitInfo{ActiveState: "inactive"}, want: OutcomeUnresolved},
		{name: "collected unknown", action: ActionStart, result: JobResultCollected, unit: UnitInfo{}, want: OutcomeUnresolved},
		{name: "future enum", action: ActionStart, result: JobResult("future-result"), unit: UnitInfo{}, want: OutcomeUnresolved},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ClassifySystemdJobResult(tc.action, tc.result, tc.unit); got != tc.want {
				t.Fatalf("outcome = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestGatewayRejectsBeforeExecutorAndBindsSocketJob(t *testing.T) {
	ledger, _, _ := testLedger(t)
	if err := ledger.EnsureJob("job-a"); err != nil {
		t.Fatal(err)
	}
	if err := ledger.EnsureJob("job-b"); err != nil {
		t.Fatal(err)
	}
	ticket, err := ledger.IssueTicket("job-a", (SystemdAction{Kind: ActionStart, Unit: "a.service"}).Canonical(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	executor := &countingSystemd{}
	gateway, err := NewGateway(ledger, StaticUnitGraph{
		"a.service": {Name: "a.service", RequiredBy: []string{"b.service"}},
		"b.service": {Name: "b.service"},
	}, executor, nil, []string{"a.service"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gateway.ExecuteSystemd(context.Background(), "job-b", ticket, SystemdAction{Kind: ActionStart, Unit: "a.service"}); err == nil {
		t.Fatal("foreign socket job was accepted")
	}
	if executor.calls != 0 {
		t.Fatal("executor was called for a foreign socket job")
	}
	if len(ledger.actions) != 0 {
		t.Fatalf("foreign ticket changed action ledger: %#v", ledger.actions)
	}
}

func TestGatewayKnownFailureIsAuditedAndUnresolvedLocks(t *testing.T) {
	ledger, _, _ := testLedger(t)
	if err := ledger.EnsureJob("job-a"); err != nil {
		t.Fatal(err)
	}
	executor := &countingSystemd{result: SystemdExecution{Result: JobResultAssert, Unit: UnitInfo{ActiveState: "inactive"}, QueueSubmitted: true, Evidence: "assert failed"}}
	gateway, err := NewGateway(ledger, StaticUnitGraph{"a.service": {Name: "a.service"}}, executor, nil, []string{"a.service"})
	if err != nil {
		t.Fatal(err)
	}
	action := SystemdAction{Kind: ActionStart, Unit: "a.service"}
	ticket, err := gateway.IssueSystemdTicket("job-a", action, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	result, err := gateway.ExecuteSystemd(context.Background(), "job-a", ticket, action)
	if err != nil || result.Outcome != OutcomeFailed || !result.QueueSubmitted {
		t.Fatalf("result = %+v, err = %v", result, err)
	}
	if _, err := ledger.TerminalJob(context.Background(), "job-a", func() (bool, error) { return true, nil }); err != nil {
		t.Fatal(err)
	}
}

func contains(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func TestRejectUnsafeUnitPropertiesAcceptsSystemdDefaults(t *testing.T) {
	// MEASURED defaults: a plain unit reports OnFailureJobMode=replacement and
	// empty action properties. The whitelist must admit that shape or every
	// real unit would be refused.
	u := UnitInfo{Name: "real.service", OnFailureJobMode: "replacement"}
	if err := rejectUnsafeUnitProperties(u); err != nil {
		t.Fatalf("systemd default unit refused: %v", err)
	}
	u.OnSuccessJobMode = "fail"
	if err := rejectUnsafeUnitProperties(u); err != nil {
		t.Fatalf("fail job mode refused: %v", err)
	}
	u.OnFailureJobMode = "isolate"
	if err := rejectUnsafeUnitProperties(u); err == nil {
		t.Fatal("isolate job mode accepted")
	}
}

func TestAnalyzeIgnoresImplicitShutdownTargetEdges(t *testing.T) {
	// MEASURED on the real-host oracle (2026-12-08): systemd reports
	// Conflicts=shutdown.target and RequiredBy containing shutdown.target on
	// every unit. Those implicit edges must not refuse stop/restart and must
	// not enter the closure.
	graph := StaticUnitGraph{
		"plain.service": {Name: "plain.service", ActiveState: "active", Conflicts: []string{"shutdown.target"}, RequiredBy: []string{"shutdown.target"}},
		"dep.service":   {Name: "dep.service", ActiveState: "active", RequiredBy: []string{"plain.service"}},
	}
	stop := SystemdAction{Kind: ActionStop, Unit: "plain.service"}
	impact, err := AnalyzeSystemdAction(context.Background(), graph, stop)
	if err != nil {
		t.Fatalf("stop with only implicit reverse edges refused: %v", err)
	}
	for _, name := range impact.UnitNames {
		if implicitSystemUnit(name) {
			t.Fatalf("implicit unit %s entered the impact set: %v", name, impact.UnitNames)
		}
	}
	// A real reverse edge still refuses the stop.
	if _, err := AnalyzeSystemdAction(context.Background(), graph, SystemdAction{Kind: ActionStop, Unit: "dep.service"}); err == nil {
		t.Fatal("stop of a RequiredBy target was admitted")
	}
	// Start keeps implicit Conflicts members out of the walk.
	if _, err := AnalyzeSystemdAction(context.Background(), graph, SystemdAction{Kind: ActionStart, Unit: "plain.service"}); err != nil {
		t.Fatalf("start with implicit Conflicts refused: %v", err)
	}
}

func TestRejectUnsafeAcceptsReplaceIrreversibly(t *testing.T) {
	// MEASURED: targets report OnFailureJobMode=replace-irreversibly by
	// default; the whitelist must admit it or every start walking a target
	// is refused.
	u := UnitInfo{Name: "local-fs.target", OnFailureJobMode: "replace-irreversibly"}
	if err := rejectUnsafeUnitProperties(u); err != nil {
		t.Fatalf("target default job mode refused: %v", err)
	}
	u.OnFailureJobMode = "flush"
	if err := rejectUnsafeUnitProperties(u); err == nil {
		t.Fatal("flush job mode accepted")
	}
}

func TestAnalyzeFiltersInfraUnitTypes(t *testing.T) {
	// MEASURED: forward Wants/Requires on real units pull in mount/swap/
	// device infrastructure (quoted dev-disk-by escapes included). The
	// closure must stay on actable units.
	graph := StaticUnitGraph{
		"app.service":     {Name: "app.service", ActiveState: "inactive", Wants: []string{"dev-disk-by\x2ddiskseq-3.swap", "local-fs.target", "data.mount"}},
		"local-fs.target": {Name: "local-fs.target", ActiveState: "active", OnFailureJobMode: "replace-irreversibly", Wants: []string{"data.mount"}},
		"data.mount":      {Name: "data.mount", ActiveState: "active"},
	}
	impact, err := AnalyzeSystemdAction(context.Background(), graph, SystemdAction{Kind: ActionStart, Unit: "app.service"})
	if err != nil {
		t.Fatalf("start with infra deps refused: %v", err)
	}
	for _, name := range impact.UnitNames {
		if implicitSystemUnit(name) {
			t.Fatalf("infra unit %s entered impact: %v", name, impact.UnitNames)
		}
	}
}

func TestParseSystemctlPropertiesStripsQuotes(t *testing.T) {
	// MEASURED: systemd quotes property values whose unit names contain
	// escaped bytes; the parser must hand validators bare names.
	u := parseSystemctlProperties("app.service", "Wants=\"dev-disk-by\\x2ddiskseq-3.swap\" local-fs.target\nRequires=\n")
	if len(u.Wants) != 2 || u.Wants[0] != `dev-disk-by\x2ddiskseq-3.swap` || u.Wants[1] != "local-fs.target" {
		t.Fatalf("wants parse = %#v", u.Wants)
	}
	if len(u.Requires) != 0 {
		t.Fatalf("requires parse = %#v", u.Requires)
	}
}

func TestAnalyzeFiltersBootTargetChains(t *testing.T) {
	// MEASURED: every service auto-carries Requires=[sysinit.target
	// system.slice]; sysinit.target pulls socket-triggered system services.
	// Start must not walk into them.
	graph := StaticUnitGraph{
		"app.service":              {Name: "app.service", ActiveState: "inactive", Requires: []string{"sysinit.target", "system.slice"}},
		"sysinit.target":           {Name: "sysinit.target", ActiveState: "active", Wants: []string{"systemd-journald.service"}},
		"systemd-journald.service": {Name: "systemd-journald.service", ActiveState: "active", TriggeredBy: []string{"systemd-journald.socket", "systemd-journald-dev-log.socket"}},
	}
	impact, err := AnalyzeSystemdAction(context.Background(), graph, SystemdAction{Kind: ActionStart, Unit: "app.service"})
	if err != nil {
		t.Fatalf("start refused through auto boot targets: %v", err)
	}
	for _, name := range impact.UnitNames {
		if implicitSystemUnit(name) || name == "systemd-journald.service" {
			t.Fatalf("boot chain unit %s entered impact: %v", name, impact.UnitNames)
		}
	}
}
