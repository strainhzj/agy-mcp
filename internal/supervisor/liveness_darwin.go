//go:build darwin

package supervisor

import (
	"os"

	"golang.org/x/sys/unix"
)

// selfBootID returns the boot identity the manager's processAlive compares
// against. Keep the sentinel in sync with internal/manager/liveness_darwin.go:
// macOS has no kernel boot id and the start-time value already pins the
// process across reboots, so a fixed non-empty sentinel keeps the manager's
// "boot id unreadable" path dormant.
func selfBootID() string { return "darwin" }

// selfStartTimeTicks mirrors manager/liveness_darwin.go: the start time as
// microseconds since the epoch via kern.proc.pid, retried a few times for the
// post-fork sysctl window.
func selfStartTimeTicks() (uint64, bool) {
	for range 3 {
		kp, err := unix.SysctlKinfoProc("kern.proc.pid", os.Getpid())
		if err == nil {
			st := kp.Proc.P_starttime
			return uint64(st.Sec)*1_000_000 + uint64(st.Usec), true
		}
	}
	return 0, false
}
