//go:build linux || darwin

package opsd

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testLedger(t *testing.T) (*Ledger, string, []byte) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	secret := []byte(strings.Repeat("s", 32))
	l, err := OpenLedger(dir, "instance-a", secret)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l, dir, secret
}

func prepareTestAction(t *testing.T, l *Ledger, job string) (*Lease, string) {
	t.Helper()
	if err := l.EnsureJob(job); err != nil {
		t.Fatal(err)
	}
	ticket, err := l.IssueTicket(job, "restart-service", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	lease, err := l.Prepare(ticket)
	if err != nil {
		t.Fatal(err)
	}
	return lease, ticket
}

func TestTicketIssuanceIsMonotonicAndOneTime(t *testing.T) {
	l, _, _ := testLedger(t)
	lease, ticket := prepareTestAction(t, l, "job-1")
	if !l.OpsIssued() {
		t.Fatal("ticket issued without ops-issued bit")
	}
	if _, err := l.Prepare(ticket); err != ErrTicketConsumed {
		t.Fatalf("ticket replay = %v, want consumed", err)
	}
	if err := lease.Complete("job finished"); err != nil {
		t.Fatal(err)
	}
	if err := lease.Complete("duplicate ack"); err != nil {
		t.Fatalf("idempotent ack = %v", err)
	}
}

func TestTerminalClosesBeforeDrainAndCarriesResult(t *testing.T) {
	l, _, _ := testLedger(t)
	lease, _ := prepareTestAction(t, l, "job-1")
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	type result struct {
		drain DrainResult
		err   error
	}
	done := make(chan result, 1)
	go func() {
		d, err := l.TerminalJob(ctx, "job-1", func() (bool, error) { return true, nil })
		done <- result{d, err}
	}()
	deadline := time.Now().Add(time.Second)
	for l.JobProtocol("job-1") != JobClosing && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if l.JobProtocol("job-1") != JobClosing {
		t.Fatal("terminal did not persist CLOSING before drain")
	}
	if _, err := l.IssueTicket("job-1", "late", time.Minute); err == nil {
		t.Fatal("CLOSING job issued another ticket")
	}
	select {
	case r := <-done:
		t.Fatalf("terminal returned before PREPARED action finished: %+v", r)
	default:
	}
	if err := lease.Complete("confirmed"); err != nil {
		t.Fatal(err)
	}
	r := <-done
	if r.err != nil || r.drain.Confirmed != 1 || len(r.drain.Unresolved) != 0 {
		t.Fatalf("terminal result = %+v (%v)", r.drain, r.err)
	}
	again, err := l.TerminalJob(ctx, "job-1", func() (bool, error) { return true, nil })
	if err != nil || again.Confirmed != 1 {
		t.Fatalf("terminal replay = %+v (%v)", again, err)
	}
}

func TestCrashRecoveryMarksPreparedUnresolved(t *testing.T) {
	l, dir, secret := testLedger(t)
	_, _ = prepareTestAction(t, l, "job-1")
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenLedger(dir, "instance-a", secret)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	status := reopened.Status()
	if len(status.Unresolved) != 1 {
		t.Fatalf("recovery unresolved = %v", status.Unresolved)
	}
	drain, err := reopened.TerminalJob(context.Background(), "job-1", func() (bool, error) { return true, nil })
	if err != nil || len(drain.Unresolved) != 1 {
		t.Fatalf("unresolved terminal = %+v (%v)", drain, err)
	}
	if !reopened.OpsIssued() {
		t.Fatal("ops-issued bit did not survive restart")
	}
}

func TestRetirementRequiresEvidenceReconciliation(t *testing.T) {
	l, _, _ := testLedger(t)
	lease, _ := prepareTestAction(t, l, "job-1")
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	// Reopen to force the prepared action through crash recovery.
	dir := l.dir
	secret := l.secret
	reopened, err := OpenLedger(dir, "instance-a", secret)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	_ = lease
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := reopened.Retire(ctx, func() (bool, error) { return true, nil }); err == nil {
		t.Fatal("retirement succeeded with unresolved action")
	}
	if reopened.Status().Instance != InstanceRetiring {
		t.Fatal("retirement did not persist RETIRING")
	}
	id := reopened.Status().Unresolved[0]
	if err := reopened.Reconcile(id, ActionConfirmed, ""); err == nil {
		t.Fatal("empty reconciliation evidence accepted")
	}
	if err := reopened.Reconcile(id, ActionConfirmed, "host process verified stopped by operator"); err != nil {
		t.Fatal(err)
	}
	proof, err := reopened.Retire(context.Background(), func() (bool, error) { return true, nil })
	if err != nil || proof.InstanceID != "instance-a" || proof.LedgerHash == "" {
		t.Fatalf("retirement proof = %+v (%v)", proof, err)
	}
	if err := reopened.EnsureJob("late"); err != ErrClosed {
		t.Fatalf("retired instance accepted a job: %v", err)
	}
}

func TestTerminalRefusesNonEmptyDomain(t *testing.T) {
	l, _, _ := testLedger(t)
	if err := l.EnsureJob("job-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := l.TerminalJob(context.Background(), "job-1", func() (bool, error) { return false, nil }); err != ErrDomainNotEmpty {
		t.Fatalf("non-empty domain = %v", err)
	}
	if l.JobProtocol("job-1") != JobClosing {
		t.Fatal("failed domain check erased CLOSING")
	}
}

func TestWALTamperingAndConcurrentWriterRefused(t *testing.T) {
	l, dir, secret := testLedger(t)
	if err := l.EnsureJob("job-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenLedger(dir, "instance-a", secret); err == nil {
		t.Fatal("second ledger writer accepted")
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "ledger.jsonl")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	b[len(b)-2] ^= 1
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenLedger(dir, "instance-a", secret); err == nil || !strings.Contains(err.Error(), "WAL") {
		t.Fatalf("tampered WAL = %v", err)
	}
}

func TestIssuedMarkerPrecedesTicketAndFailureRefusesIssuance(t *testing.T) {
	l, dir, _ := testLedger(t)
	marker := filepath.Join(dir, "ops-issued")
	l.SetIssuedMarker(marker)
	if err := l.EnsureJob("job-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := l.IssueTicket("job-1", "restart", time.Minute); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(marker)
	if err != nil || strings.TrimSpace(string(b)) != "true" {
		t.Fatalf("issued marker = %q (%v)", b, err)
	}
	l2, dir2, _ := testLedger(t)
	l2.SetIssuedMarker(dir2) // a directory cannot be replaced by the marker file
	if err := l2.EnsureJob("job-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := l2.IssueTicket("job-1", "restart", time.Minute); err == nil {
		t.Fatal("ticket issued after marker persistence failed")
	}
}
