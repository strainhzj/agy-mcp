//go:build !linux && !darwin

package opsd

import (
	"os/exec"
	"syscall"
)

func scriptProcAttr(_ RegisteredScript) *syscall.SysProcAttr { return nil }

func terminateScript(cmd *exec.Cmd) {
	if cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
}
