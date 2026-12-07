//go:build linux || darwin

package opsd

import (
	"errors"
	"testing"
	"time"
)

func TestWALPersistenceFailurePoisonsAdmission(t *testing.T) {
	ledger, _, _ := testLedger(t)
	if err := ledger.EnsureJob("job-a"); err != nil {
		t.Fatal(err)
	}
	if err := ledger.file.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := ledger.IssueTicket("job-a", "legacy", time.Minute); !errors.Is(err, ErrPersistence) {
		t.Fatalf("first persistence failure = %v", err)
	}
	if _, err := ledger.IssueTicket("job-a", "legacy", time.Minute); !errors.Is(err, ErrPersistence) {
		t.Fatalf("poisoned ledger admitted a retry: %v", err)
	}
}
