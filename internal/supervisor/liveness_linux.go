//go:build linux

package supervisor

import (
	"os"
	"strconv"
	"strings"
)

// selfBootID returns the boot identity the manager's processAlive compares
// against (design section 4.4-2 holder registry). Keep the values in sync
// with internal/manager/liveness_*.go: linux reads the kernel boot id,
// darwin returns a fixed sentinel (its start-time value already pins the
// process across reboots). An empty value is legal: when the host exposes no
// boot id the manager's comparison sees "" == "" and falls through to the
// pid-and-start-time checks.
func selfBootID() string {
	b, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// selfStartTimeTicks returns this process's start time in the same units the
// manager's liveness reads for the same pid (clock ticks since boot on
// linux; microseconds since the epoch on darwin). ok is false when the read
// fails, in which case the holder row records 0 and the sweep falls back to
// the name-based check.
func selfStartTimeTicks() (uint64, bool) {
	b, err := os.ReadFile("/proc/self/stat")
	if err != nil {
		return 0, false
	}
	// Field 22 (starttime); field 2 is parenthesized, so scan after the last
	// ')' (see manager.parseStartTimeTicks for the field arithmetic).
	i := strings.LastIndexByte(string(b), ')')
	if i < 0 {
		return 0, false
	}
	const startTimeIdx = 19 // field 22 - field 3
	idx := 0
	for _, f := range strings.Fields(string(b[i+1:])) {
		if idx == startTimeIdx {
			ticks, err := strconv.ParseUint(f, 10, 64)
			if err != nil {
				return 0, false
			}
			return ticks, true
		}
		idx++
	}
	return 0, false
}
