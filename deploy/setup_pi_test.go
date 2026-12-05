package deploy_test

import (
	"os"
	"strings"
	"testing"
)

// These fragment tests pin the nftables egress whitelist shape in
// setup-pi-local-root.sh against the three defects the remediation review
// caught (R-1 rules fused by command-substitution newline stripping, R-2 a
// basename cgroup path that misses nested subtrees, R-3 the instance's own
// HTTP replies dropped for lack of an established-state accept). The script
// only runs as root with nft on a real kernel, so these string assertions are
// the cross-platform red line; the authoritative syntax check is the script's
// own PI_SETUP_DRY_RUN=1 path (nft --check on the host).
func TestSetupPiLocalRootRulesetShape(t *testing.T) {
	b, err := os.ReadFile("setup-pi-local-root.sh")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	must := []string{
		// The ruleset is staged into a file, checked with nft --check, and
		// only then applied: an inline heredoc that interpolates a captured
		// rule line fuses rules when command substitution strips the
		// newline (R-1).
		`nft -c -f "$RULES_FILE"`,
		`nft -f "$RULES_FILE"`,
		// The cgroup match uses the subtree-relative path (R-2), not a
		// basename that mismatches nested subtrees or collides with a
		// same-named directory elsewhere.
		`CG_REL=${CG#"$CG_ROOT"/}`,
		// The instance's own replies leave from the same cgroup; without an
		// established/related accept ahead of the drop they are dropped and
		// the server cannot answer the bridge (R-3). The accept must be
		// cgroup-scoped like every rule here, not host-wide.
		`ct state established,related counter accept`,
		// The dry-run path is the deployment precheck (nft --check against
		// the real kernel, no mutation). The kernel resolves cgroup paths in
		// check mode, so the dry run creates the empty subtree and removes
		// again only what it created (a pre-existing subtree is left alone).
		`PI_SETUP_DRY_RUN`,
		`if [ -n "$DRY_RUN" ] && [ ! -d "$CG" ]; then`,
		`CG_CREATED=1`,
		`rmdir "$d" 2>/dev/null || break`,
		// A trailing slash would inflate the level count; it is normalized.
		`CG=${CG%/}`,
	}
	for _, fragment := range must {
		if !strings.Contains(s, fragment) {
			t.Errorf("setup-pi-local-root.sh missing egress fragment %q", fragment)
		}
	}
	for _, stale := range []string{
		// The fused-rules heredoc shape: a captured rule variable expanded
		// inside the ruleset text.
		`$V6_RULE`,
		`$TCP_ACCEPT`,
		`nft -f - <<EOF`,
		// The basename path (R-2).
		`CG_NAME=$(basename "$CG")`,
	} {
		if strings.Contains(s, stale) {
			t.Errorf("setup-pi-local-root.sh still carries the broken ruleset shape %q", stale)
		}
	}
	// Order: the established accept must precede the final drop, or the
	// replies it exists to save are already gone.
	accept := strings.Index(s, `ct state established,related counter accept`)
	drop := strings.Index(s, `socket cgroupv2 level %s "%s" counter drop`)
	if accept == -1 || drop == -1 || accept > drop {
		t.Errorf("established accept must precede the cgroup drop (accept=%d drop=%d)", accept, drop)
	}
	// Order: the CG validation must precede the cgroup mutation block, or a
	// bad argument (the hierarchy root itself, say) would mkdir, write limits
	// and chown first and only then die.
	validate := strings.Index(s, `case "$CG" in`)
	mutate := strings.Index(s, `mkdir -p "$CG"`)
	if validate == -1 || mutate == -1 || validate > mutate {
		t.Errorf("CG validation must precede the cgroup mutation (validate=%d mutate=%d)", validate, mutate)
	}
	// The dry-run path must exit before the live table replacement and the
	// apply, and the cgroup mutation must be skipped under dry-run.
	for _, pair := range [][2]string{
		{`if [ -z "$DRY_RUN" ]; then`, `mount -o remount,rw /sys/fs/cgroup`},
		{`if [ -n "$DRY_RUN" ]; then`, `nft -f "$RULES_FILE"`},
	} {
		guard := strings.Index(s, pair[0])
		mutated := strings.Index(s, pair[1])
		if guard == -1 || mutated == -1 || guard > mutated {
			t.Errorf("%q must guard %q (guard=%d mutated=%d)", pair[0], pair[1], guard, mutated)
		}
	}
}
