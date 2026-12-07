package opsd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// ExecScriptRunner executes only the registered path and fixed argv. A helper
// binary is required when NoNewPrivs must be set before the script interpreter
// is entered; the production agy-mcp binary supplies the helper subcommand.
type ExecScriptRunner struct {
	HelperPath string
	KillGrace  time.Duration
}

func NewExecScriptRunner(helperPath string) *ExecScriptRunner {
	return &ExecScriptRunner{HelperPath: helperPath, KillGrace: time.Second}
}

func (r *ExecScriptRunner) ExecuteScript(ctx context.Context, script RegisteredScript) (ScriptExecution, error) {
	if r == nil || r.HelperPath == "" {
		return ScriptExecution{}, fmt.Errorf("%w: script helper is not configured", ErrScriptPolicy)
	}
	if err := validateScriptSpec(script.ScriptSpec); err != nil {
		return ScriptExecution{}, err
	}
	args := []string{"opsd-script-helper", script.Path}
	args = append(args, script.FixedArgv...)
	cmd := exec.Command(r.HelperPath, args...)
	cmd.Env = []string{
		"PATH=/usr/bin:/bin", "HOME=/", "LANG=C", "LC_ALL=C", "AGY_OPSD_SCRIPT_HELPER=1",
		fmt.Sprintf("AGY_OPSD_SCRIPT_DEVICE=%d", script.Device),
		fmt.Sprintf("AGY_OPSD_SCRIPT_INODE=%d", script.Inode),
		fmt.Sprintf("AGY_OPSD_SCRIPT_MODE=%o", script.Mode),
		fmt.Sprintf("AGY_OPSD_SCRIPT_SIZE=%d", script.Size),
		"AGY_OPSD_SCRIPT_SHA256=" + script.ContentSHA256,
		"AGY_OPSD_SCRIPT_ARGV_SHA256=" + fixedArgvDigest(script.FixedArgv),
		fmt.Sprintf("AGY_OPSD_SCRIPT_UID=%d", script.UID),
		fmt.Sprintf("AGY_OPSD_SCRIPT_GID=%d", script.GID),
		"AGY_OPSD_SCRIPT_GROUPS=" + encodeScriptGroups(script.SupplementaryGroups),
	}
	cmd.SysProcAttr = scriptProcAttr(script)
	stdout := cappedBuffer{remaining: 64 << 10}
	stderr := cappedBuffer{remaining: 64 << 10}
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return ScriptExecution{}, err
	}
	wait := make(chan error, 1)
	go func() { wait <- cmd.Wait() }()
	select {
	case err := <-wait:
		if err == nil {
			return ScriptExecution{ExitCode: 0, Evidence: strings.TrimSpace(stdout.String())}, nil
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return ScriptExecution{ExitCode: exitErr.ExitCode(), Evidence: strings.TrimSpace(stderr.String())}, nil
		}
		return ScriptExecution{}, err
	case <-ctx.Done():
		terminateScript(cmd)
		select {
		case <-wait:
		case <-time.After(r.KillGrace):
			_ = cmd.Process.Kill()
			<-wait
		}
		return ScriptExecution{}, ctx.Err()
	}
}

// cappedBuffer keeps script diagnostics bounded and never passes them to a
// shell or an unbounded host log.
type cappedBuffer struct {
	bytes.Buffer
	remaining int
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	if b.remaining == 0 {
		return len(p), nil
	}
	if len(p) > b.remaining {
		p = p[:b.remaining]
	}
	b.remaining -= len(p)
	return b.Buffer.Write(p)
}

func (b *cappedBuffer) String() string { return b.Buffer.String() }

func encodeScriptGroups(groups []uint32) string {
	values := make([]string, len(groups))
	for i, gid := range groups {
		values[i] = strconv.FormatUint(uint64(gid), 10)
	}
	return strings.Join(values, ",")
}
