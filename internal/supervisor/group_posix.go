//go:build linux || darwin

package supervisor

import (
	"log"
	"syscall"
	"time"

	"github.com/tphakala/agy-mcp/v2/internal/proc"
)

// groupHandle is the process-tree kill seam both spawn paths share: the exec
// path wraps proc.Track's group, the raw spawn path wraps the clone3 child's
// own group (setsid made pid == pgid).
type groupHandle interface {
	Terminate(sig syscall.Signal) error
	Close() error
}

// rawGroupHandle kills the worker's process group by -pgid. Close is a no-op:
// the raw path reaps through proc.WaitPid, which is the only reaper for the
// child.
type rawGroupHandle struct{ pgid int }

func (g rawGroupHandle) Terminate(sig syscall.Signal) error {
	return syscall.Kill(-g.pgid, sig)
}

func (g rawGroupHandle) Close() error { return nil }

// reapRefusedWorker reaps the raw-spawned worker after a pre-release refusal.
// The handshake's EOF makes the wrapper exit 125 before exec'ing agy, so the
// wait normally returns at once; the bound is the safety net for a wrapper
// wedged before its dd. Escalation kills the worker's own session (setsid
// made pid == pgid == sid), which cannot reach the supervisor. A worker the
// kernel still will not reap is left to the goroutine: it finishes whenever
// the kernel allows, and the job already reports its refusal.
func reapRefusedWorker(jobID string, pid int) {
	type reapResult struct{}
	done := make(chan reapResult)
	go func() {
		if _, err := proc.WaitPid(pid); err != nil {
			log.Printf("job %s: refused worker %d reap: %v", jobID, pid, err)
		}
		close(done)
	}()
	select {
	case <-done:
		return
	case <-time.After(refusalReapGrace):
		log.Printf("job %s: refused worker %d did not exit within %s; killing its session", jobID, pid, refusalReapGrace)
		_ = syscall.Kill(-pid, syscall.SIGKILL)
	}
	select {
	case <-done:
	case <-time.After(refusalReapGrace):
		log.Printf("job %s: refused worker %d still unreaped after SIGKILL; leaving it to the kernel", jobID, pid)
	}
}
