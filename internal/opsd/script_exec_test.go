//go:build linux || darwin

package opsd

import (
	"context"
	"strings"
	"testing"
	"time"
)

// TestScriptRunnerStartsHelper pins the fork shape of the script runner: the
// helper must START under the session attributes the runner applies (setsid +
// pdeathsig only) in daemon-like environments, whose stdio is a journal
// socket, not a tty. The historical Setsid+Setpgid+Noctty combination fails
// the fork with EPERM/ENOTTY there (MEASURED 2026-12-09), which this test
// catches because its stdio is exactly such a non-tty pipe. /bin/true stands
// in for the helper binary: the runner only forks and waits, so a zero exit
// is a complete execution.
func TestScriptRunnerStartsHelper(t *testing.T) {
	runner := NewExecScriptRunner("/bin/true")
	result, err := runner.ExecuteScript(context.Background(), RegisteredScript{
		ScriptSpec: ScriptSpec{
			Name: "probe", Path: "/bin/true", UID: 1001, GID: 1001, NoNewPrivs: true,
		},
	})
	if err != nil {
		t.Fatalf("ExecuteScript: %v", err)
	}
	if result.ExitCode != 0 {
		t.Fatalf("exit code = %d", result.ExitCode)
	}
	// A failing helper still reports through ExitError without surfacing as a
	// runner error; pin that shape too, since the unresolved classification
	// depends on the distinction (a lost executor, not a failed script).
	failing := NewExecScriptRunner("/bin/false")
	result, err = failing.ExecuteScript(context.Background(), RegisteredScript{
		ScriptSpec: ScriptSpec{
			Name: "probe", Path: "/bin/false", UID: 1001, GID: 1001, NoNewPrivs: true,
		},
	})
	if err != nil {
		t.Fatalf("ExecuteScript (failing helper): %v", err)
	}
	if result.ExitCode != 1 || strings.TrimSpace(result.Evidence) != "" {
		t.Fatalf("failing helper = exit %d, evidence %q", result.ExitCode, result.Evidence)
	}
	_ = time.Second
}
