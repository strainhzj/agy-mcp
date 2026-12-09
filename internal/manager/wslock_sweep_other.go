//go:build !linux

package manager

import (
	"fmt"

	"github.com/tphakala/agy-mcp/v2/internal/wslock"
)

// canSweepDeadRunningHolder mirrors the Linux verdict (design section 4.4-2
// recovery rules). A previous boot's workers are all dead by definition, so
// a cross-boot row sweeps; a same-boot running row has no delegated-cgroup
// primitive to verify its population with and stays fail-closed (this
// platform never spawns raw workers, so such rows only appear from foreign
// state).
func (m *Manager) canSweepDeadRunningHolder(h wslock.Holder) (sweepable bool, reason string) {
	curBoot := readBootID()
	if curBoot != "" && h.BootID != "" && h.BootID != curBoot {
		return true, ""
	}
	return false, "this platform has no delegated cgroups; the worker population cannot be verified"
}
