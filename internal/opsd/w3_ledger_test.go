//go:build linux || darwin

package opsd

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestPreparedSocketBindingAndClosingRecovery(t *testing.T) {
	ledger, dir, secret := testLedger(t)
	if err := ledger.EnsureJob("job-a"); err != nil {
		t.Fatal(err)
	}
	if err := ledger.EnsureJob("job-b"); err != nil {
		t.Fatal(err)
	}
	ticket, err := ledger.IssueTicket("job-a", "legacy", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ledger.PrepareForJob("job-b", ticket, ""); err != ErrInvalidTicket {
		t.Fatalf("foreign socket prepare = %v", err)
	}
	if ledger.JobProtocol("job-a") != JobOpen {
		t.Fatal("foreign socket changed job state")
	}
	if err := ledger.BeginTerminal("job-a"); err != nil {
		t.Fatal(err)
	}
	if ledger.JobProtocol("job-a") != JobClosing {
		t.Fatal("CLOSING was not durable")
	}
	if _, err := ledger.PrepareForJob("job-a", ticket, ""); err == nil {
		t.Fatal("CLOSING job admitted a late action")
	}
	if err := ledger.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenLedger(dir, "instance-a", secret)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if reopened.JobProtocol("job-a") != JobClosing {
		t.Fatalf("recovered protocol = %q", reopened.JobProtocol("job-a"))
	}
	if _, err := reopened.DrainTerminal(context.Background(), "job-a", func() (bool, error) { return true, nil }); err != nil {
		t.Fatal(err)
	}
	if reopened.JobProtocol("job-a") != JobTerminal {
		t.Fatal("recovered CLOSING did not reach TERMINAL")
	}
}

func TestUnresolvedAckIsIdempotentAndRequiresEvidenceToClear(t *testing.T) {
	ledger, _, _ := testLedger(t)
	if err := ledger.EnsureJob("job-a"); err != nil {
		t.Fatal(err)
	}
	ticket, err := ledger.IssueTicket("job-a", "legacy", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	lease, err := ledger.Prepare(ticket)
	if err != nil {
		t.Fatal(err)
	}
	if err := lease.Unresolve("executor connection lost"); err != nil {
		t.Fatal(err)
	}
	if err := lease.Unresolve("duplicate unresolved ack"); err != nil {
		t.Fatal(err)
	}
	id := ledger.Status().Unresolved[0]
	if err := ledger.Reconcile(id, ActionConfirmed, "operator observed process exit"); err != nil {
		t.Fatal(err)
	}
	if err := ledger.Reconcile(id, ActionConfirmed, "idempotent retry"); err != nil {
		t.Fatal(err)
	}
	if len(ledger.Status().Unresolved) != 0 {
		t.Fatal("reconciliation left unresolved action")
	}
}

func TestTicketRejectConsumesOnlyMatchingTicket(t *testing.T) {
	ledger, _, _ := testLedger(t)
	if err := ledger.EnsureJob("job-a"); err != nil {
		t.Fatal(err)
	}
	ticket, err := ledger.IssueTicket("job-a", "systemd/start/a.service", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := ledger.RejectTicket("job-a", ticket, "unsafe dependency closure"); err != nil {
		t.Fatal(err)
	}
	if _, err := ledger.Prepare(ticket); err != ErrTicketConsumed {
		t.Fatalf("rejected ticket replay = %v", err)
	}
	if err := ledger.RejectTicket("job-b", ticket, "wrong socket"); err == nil || !strings.Contains(err.Error(), "invalid") {
		t.Fatalf("wrong socket rejection = %v", err)
	}
}
