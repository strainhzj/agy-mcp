//go:build darwin

package opsd

import (
	"os/exec"
	"syscall"
)

func scriptProcAttr(script RegisteredScript) *syscall.SysProcAttr {
	return &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: uint32(script.UID), Gid: uint32(script.GID), Groups: script.SupplementaryGroups},
		Setsid:     true,
		Setpgid:    true,
		Noctty:     true,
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
