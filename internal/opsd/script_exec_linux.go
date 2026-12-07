//go:build linux

package opsd

import (
	"os/exec"
	"syscall"
)

// The helper applies UID/GID after dropping the capability bounding set. Setting
// Credential here would drop identity before the helper can prove the five-set
// boundary, so the identity is passed as a helper-only proof instead.
func scriptProcAttr(_ RegisteredScript) *syscall.SysProcAttr {
	return &syscall.SysProcAttr{
		Setsid:    true,
		Setpgid:   true,
		Noctty:    true,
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
