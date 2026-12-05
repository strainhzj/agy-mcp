//go:build linux || darwin

package supervisor

import (
	"os/exec"
	"syscall"

	"github.com/tphakala/agy-mcp/v2/internal/jobstore"
)

// signalExitCode maps a signal-terminated agy to a sentinel exit code. SIGTERM and
// SIGINT are the cancel sentinels (a manager cancel and the hard-timeout kill both
// forward SIGTERM); any other signal (SIGKILL from an OOM, SIGSEGV from a crash)
// maps to 128+signal so Status reports a failure rather than a clean cancel. A
// wait status that is not a signal death falls back to the cancel sentinel,
// preserving the prior behavior for that unreachable case.
func signalExitCode(ee *exec.ExitError) int {
	ws, ok := ee.Sys().(syscall.WaitStatus)
	if !ok || !ws.Signaled() {
		return jobstore.ExitSIGTERM
	}
	switch ws.Signal() {
	case syscall.SIGTERM:
		return jobstore.ExitSIGTERM
	case syscall.SIGINT:
		return jobstore.ExitSIGINT
	default:
		return 128 + int(ws.Signal())
	}
}

// sigtermDeath reports whether waitErr is a death by the SIGTERM signal itself,
// as opposed to a process that exited with a status code on its own. It keys the
// run classification's external-termination recheck (the F-08 race: a systemd
// stop SIGTERMs the whole control group, so agy can be reaped before the
// supervisor has classified the same signal, and only a true signal death is
// proof that the SIGTERM reached the worker). A spontaneous exit status of 143
// is deliberately NOT matched: the classification must stay conservative and
// widen only along the measured race, not along coincidental exit codes.
func sigtermDeath(ee *exec.ExitError) bool {
	ws, ok := ee.Sys().(syscall.WaitStatus)
	return ok && ws.Signaled() && ws.Signal() == syscall.SIGTERM
}
