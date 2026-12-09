//go:build linux || darwin

package opsd

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

type errorSystemd struct {
	queue bool
}

func (f errorSystemd) ExecuteSystemd(context.Context, SystemdAction, Impact) (SystemdExecution, error) {
	return SystemdExecution{QueueSubmitted: f.queue, Evidence: "fake systemd refusal"}, errors.New("fake systemd unavailable")
}

func TestFakeSystemdPreQueueFailureCancelsPreparedAction(t *testing.T) {
	ledger, _, _ := testLedger(t)
	if err := ledger.EnsureJob("job-a"); err != nil {
		t.Fatal(err)
	}
	gateway, err := NewGateway(ledger, StaticUnitGraph{"a.service": {Name: "a.service"}}, errorSystemd{}, nil, []string{"a.service"})
	if err != nil {
		t.Fatal(err)
	}
	action := SystemdAction{Kind: ActionStart, Unit: "a.service"}
	ticket, err := gateway.IssueSystemdTicket("job-a", action, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	result, err := gateway.ExecuteSystemd(context.Background(), "job-a", ticket, action)
	if err != nil || result.Outcome != OutcomeRejected || result.QueueSubmitted {
		t.Fatalf("pre-queue result = %+v, err=%v", result, err)
	}
	if got := ledger.actions[result.ActionID]; got != ActionCancelled {
		t.Fatalf("prepared action state = %q, want cancelled", got)
	}
}

func TestFakeSystemdPostQueueLossIsUnresolved(t *testing.T) {
	ledger, _, _ := testLedger(t)
	if err := ledger.EnsureJob("job-a"); err != nil {
		t.Fatal(err)
	}
	gateway, err := NewGateway(ledger, StaticUnitGraph{"a.service": {Name: "a.service"}}, errorSystemd{queue: true}, nil, []string{"a.service"})
	if err != nil {
		t.Fatal(err)
	}
	action := SystemdAction{Kind: ActionStart, Unit: "a.service"}
	ticket, err := gateway.IssueSystemdTicket("job-a", action, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	result, err := gateway.ExecuteSystemd(context.Background(), "job-a", ticket, action)
	if err != nil || result.Outcome != OutcomeUnresolved || !result.QueueSubmitted {
		t.Fatalf("post-queue result = %+v, err=%v", result, err)
	}
	if got := ledger.actions[result.ActionID]; got != ActionUnresolved {
		t.Fatalf("action state = %q, want unresolved", got)
	}
}

func TestSystemdTriggerUnionIsSortedAndBounded(t *testing.T) {
	graph := StaticUnitGraph{
		"a.service": {Name: "a.service", OnFailure: []string{"z.service"}, OnSuccess: []string{"b.service"}},
		"z.service": {Name: "z.service"},
		"b.service": {Name: "b.service"},
	}
	impact, err := AnalyzeSystemdAction(context.Background(), graph, SystemdAction{Kind: ActionStart, Unit: "a.service"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(impact.TriggerUnion, ",") != "b.service,z.service" {
		t.Fatalf("trigger union = %v", impact.TriggerUnion)
	}
}
