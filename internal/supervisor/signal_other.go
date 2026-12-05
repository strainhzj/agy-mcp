//go:build !linux && !windows && !darwin

package supervisor

import (
	"os/exec"

	"github.com/tphakala/agy-mcp/v2/internal/jobstore"
)

// signalExitCode stub so the package builds on platforms without a supervision
// implementation (e.g. FreeBSD). Run refuses early there (proc.Supported is false),
// so this is never reached at runtime.
func signalExitCode(_ *exec.ExitError) int { return jobstore.ExitSIGTERM }

// sigtermDeath stub: these platforms have no wait-status signal decomposition and
// no external-termination delivery to speak of, so the run classification's
// external-termination recheck must never fire. Run refuses before any of this is
// reachable (proc.Supported is false).
func sigtermDeath(_ *exec.ExitError) bool { return false }
