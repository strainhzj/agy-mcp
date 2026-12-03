//go:build linux || darwin

package supervisor

import (
	"os"
	"os/signal"
	"syscall"

	"github.com/tphakala/agy-mcp/v2/internal/jobstore"
)

// waitForCancel reports a manager cancel to Run. The manager sends the
// supervisor SIGTERM, so this installs a SIGTERM handler. A SIGTERM is
// ambiguous: the manager sends one for a cancel, and a systemd stop of the
// whole unit sends the same signal to the same process for an infrastructure
// termination (a restart or a host stop). The cancel sentinel file is the
// discriminator - the manager writes it BEFORE the signal, so at signal time a
// present file means manager cancel and an absent file means external
// termination, which must surface as interrupted and never as a fabricated
// cancel (MEASURED 2026-12-03: a service restart during a running job reported
// "cancelled" where the plan requires "interrupted").
//
// The signal channel is buffered so a SIGTERM that lands before the forwarding
// goroutine reads it is held, not lost; Run installs the handler before
// creating the job files, so the "out/err exist" readiness barrier tests rely
// on also means the cancel handler is already in place.
//
// stop releases the handler and the goroutine; Run defers it. On the external
// path Run returns without writing the exit-code sentinel, so the manager's
// restore classifies the job as interrupted; without that skip the sentinel
// would pre-empt the restore classification.
func waitForCancel(jobDir string) (cancel <-chan struct{}, external <-chan struct{}, stop func()) {
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM)
	cancelCh := make(chan struct{})
	externalCh := make(chan struct{})
	done := make(chan struct{})
	go func() {
		select {
		case <-sig:
			if _, err := os.Stat(jobstore.CancelPath(jobDir)); err == nil {
				close(cancelCh)
			} else {
				close(externalCh)
			}
		case <-done:
		}
	}()
	return cancelCh, externalCh, func() {
		signal.Stop(sig)
		close(done)
	}
}
