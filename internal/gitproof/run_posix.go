//go:build linux || darwin

package gitproof

import (
	"errors"
	"fmt"
	"os/exec"
	"syscall"

	"github.com/tphakala/agy-mcp/v2/internal/proc"
)

// runTracked starts cmd in its own session, then waits with context
// cancellation and a bounded drain delay. On cancellation the whole process
// group is killed, including Git's internal pack-objects child; killing only
// the Git parent would leave the expensive work running.
func runTracked(cmd *exec.Cmd, cancel <-chan struct{}) error {
	proc.ConfigureSession(cmd)
	if err := cmd.Start(); err != nil {
		return err
	}
	group, err := proc.Track(cmd, true)
	if err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return err
	}
	defer group.Close()
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		return err
	case <-cancel:
		_ = group.Terminate(syscall.SIGKILL)
		// Git's pipe holders are killed with the group, so the wait normally
		// returns immediately. WaitDelay is a second bound in case a descendant
		// escaped into another session.
		return fmt.Errorf("git %s: %w", cmd.Args[0], errCanceled)
	}
}

var errCanceled = errors.New("command canceled")
