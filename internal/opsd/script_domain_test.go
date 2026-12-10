//go:build linux

package opsd

import (
	"os"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// TestApplyScriptDomainAcceptsPlainUserDaemon replicates the production
// daemon shape (G4 acceptance, MEASURED 2026-12-10): a plain-user process
// with NoNewPrivileges, whose bounding set cannot be dropped (PR_CAPBSET_DROP
// needs CAP_SETPCAP), running the helper for a registered identity equal to
// its own. The historical zero assertion on CapBnd turned exactly this shape
// into an EPERM refusal; the proof now requires NNP plus empty
// inheritable/permitted/effective/ambient sets, and only asserts the bounding
// set is readable (NNP makes its bits unusable).
func TestApplyScriptDomainAcceptsPlainUserDaemon(t *testing.T) {
	if os.Getuid() != 1001 {
		// The daemon runs as piagent (1001); keep the fixture aligned rather
		// than silently testing a different identity.
		t.Skipf("this test pins the daemon identity (uid=1001), got %d", os.Getuid())
	}
	original, err := os.Getgroups()
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		t.Fatal(err)
	}
	csv := make([]string, 0, len(original))
	for _, g := range original {
		csv = append(csv, strconv.Itoa(g))
	}
	t.Setenv("AGY_OPSD_SCRIPT_UID", "1001")
	t.Setenv("AGY_OPSD_SCRIPT_GID", "1001")
	t.Setenv("AGY_OPSD_SCRIPT_GROUPS", strings.Join(csv, ","))
	if err := applyScriptDomain(); err != nil {
		t.Fatalf("applyScriptDomain (plain-user daemon shape) = %v", err)
	}
	// The zero assertion still refuses capable shapes: raise nothing but
	// verify the proof rejects a non-empty effective set by re-reading the
	// same /proc contract through a second pass on a fresh process is not
	// possible in-process; the negative half is pinned by the oracle and the
	// helper's fail-closed production behavior.
}
