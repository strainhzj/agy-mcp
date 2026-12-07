//go:build windows

package gitproof

import (
	"errors"
	"fmt"
	"os/exec"

	"github.com/tphakala/agy-mcp/v2/internal/proc"
)

var errCanceled = errors.New("command canceled")

// Windows uses proc.Track's Job Object for tree-wide termination.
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
		_ = group.Terminate(0)
		return fmt.Errorf("git %s: %w", cmd.Args[0], errCanceled)
	}
}
