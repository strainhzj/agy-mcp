//go:build linux

package opsd

import (
	"os/exec"
	"syscall"
)

// The helper applies UID/GID after dropping the capability bounding set. Setting
// Credential here would drop identity before the helper can prove the five-set
// boundary, so the identity is passed as a helper-only proof instead.
//
// Only Setsid + Pdeathsig: the Setpgid + Noctty combination the helper
// historically carried kills the fork outright in daemon-like environments -
// Go's child-side attribute application order makes setsid-after-setpgid fail
// with EPERM, and Noctty runs TIOCSCTTY on the (journal-socket) stdio, which
// fails with ENOTTY (MEASURED 2026-12-09 on the production daemon and
// reproduced in an isolated probe; the W3 oracle never hit it because root
// test runs had tty-adjacent stdio). Setsid alone already gives the helper a
// fresh session and process group (pid == pgid == sid), which is what the
// kill-process-group path relies on.
func scriptProcAttr(_ RegisteredScript) *syscall.SysProcAttr {
	return &syscall.SysProcAttr{
		Setsid:    true,
		Pdeathsig: syscall.SIGKILL,
	}
}

func terminateScript(cmd *exec.Cmd) {
	if cmd.Process == nil {
		return
	}
	if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); err != nil {
		_ = cmd.Process.Kill()
	}
}
