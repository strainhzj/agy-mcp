package supervisor

import (
	"testing"
	"time"

	"github.com/tphakala/agy-mcp/v2/internal/jobstore"
)

func TestWaitForCancelFiresOnSentinel(t *testing.T) {
	dir := t.TempDir()
	// The middle return value is the POSIX-only external-termination channel
	// (systemd never signals a Windows unit), so the tests have no use for it.
	cancel, _, stop := waitForCancel(dir)
	defer stop()

	select {
	case <-cancel:
		t.Fatal("cancel fired before the sentinel was written")
	case <-time.After(100 * time.Millisecond):
	}

	// Through the canonical writer the manager uses, so this test cannot drift
	// from the shape requestCancel actually produces.
	if err := jobstore.WriteCancelDir(dir); err != nil {
		t.Fatal(err)
	}
	select {
	case <-cancel:
	case <-time.After(3 * time.Second):
		t.Fatal("cancel did not fire after the sentinel was written")
	}
}

// TestWaitForCancelStopWithoutSentinel: stop must end the polling goroutine
// cleanly when no cancel ever arrives.
func TestWaitForCancelStopWithoutSentinel(t *testing.T) {
	dir := t.TempDir()
	cancel, _, stop := waitForCancel(dir)
	stop()
	// The channel must not have been closed by stop (no cancel was requested).
	select {
	case <-cancel:
		t.Fatal("cancel must not fire when only stop was called")
	case <-time.After(50 * time.Millisecond):
	}
}
