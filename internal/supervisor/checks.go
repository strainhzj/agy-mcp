//go:build linux || darwin

package supervisor

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/tphakala/agy-mcp/v2/internal/jobstore"
	"github.com/tphakala/agy-mcp/v2/internal/policy"
)

// preReleaseChecks re-validates, before the worker is released, the state the
// admission vetted: the hooks digest must match the recorded one, and the
// served tree's git shape must stay inside the supported envelope. A mismatch
// refuses the worker (design section 4.0-9: a refusal reads as a failed job,
// never as a degraded release).
//
// The tree is the served root the manager recorded (meta.ExportRoot, the
// control-plane spelling), not the worker-view cwd (meta.Cwd, the /workspace
// spelling that does not exist in the control plane's namespace). The cwd is
// only a fallback for metas old enough to predate ExportRoot.
func preReleaseChecks(meta jobstore.Meta, jobDir string) error {
	root := meta.ExportRoot
	if root == "" {
		root = meta.Cwd
	}
	if root == "" {
		return nil
	}
	// Hooks identity: the recorded digest is what admission hashed. The
	// comparison is unconditional: the empty digest matches only another
	// empty one, so a hooks file that APPEARS after admission (the recorded
	// digest is empty) refuses exactly like one that changes (G2d: the old
	// recorded-only guard would have missed that injection).
	if got := policy.HooksDigest(root); got != meta.HooksSHA256 {
		if meta.HooksSHA256 == "" {
			return fmt.Errorf("hooks identity mismatch: the workspace's .agents/hooks.json appeared after admission (recorded none, on disk %s)", shortHash(got))
		}
		return fmt.Errorf("hooks identity mismatch: the workspace's .agents/hooks.json changed after admission (recorded %s, on disk %s)", shortHash(meta.HooksSHA256), shortHash(got))
	}
	return checkGitShape(root, jobDir, meta.ExportRoot != "")
}

// checkGitShape validates the served tree's git form against the supported
// envelope (design section 4.0-5). On a protected writable instance
// (exportRootVetted: the manager recorded an ExportRoot, so admission knew
// the tree as a git workspace) a missing .git is itself a degraded shape -
// admission would never have served such a tree, so its absence at release
// time means the tree was stripped under the job. Other callers (old metas
// that carry only a cwd) keep the historical lenient reading: a .git
// directory must exist when git is in play at all, and the forms the trusted
// layer cannot carry - submodule stores, alternate object stores, external
// hooks or fsmonitor - refuse the job with a git-shape-degraded marker.
func checkGitShape(root, jobDir string, exportRootVetted bool) error {
	gitDir := filepath.Join(root, ".git")
	info, err := os.Stat(gitDir)
	if err != nil {
		if exportRootVetted {
			_ = markGitShapeDegraded(jobDir)
			return fmt.Errorf("git shape degraded: the served tree has no .git directory (admission vetted a git workspace)")
		}
		return nil // no git here: nothing to validate
	}
	if !info.IsDir() {
		_ = markGitShapeDegraded(jobDir)
		return fmt.Errorf("git shape degraded: .git is not a directory (worktree or gitfile layouts are not served)")
	}
	for _, rel := range []string{"modules", "objects/info/alternates"} {
		if _, err := os.Stat(filepath.Join(gitDir, rel)); err == nil {
			_ = markGitShapeDegraded(jobDir)
			return fmt.Errorf("git shape degraded: %s present; submodule and alternate stores are not served", rel)
		}
	}
	cfg, err := os.ReadFile(filepath.Join(gitDir, "config"))
	if err != nil {
		return nil
	}
	for _, line := range strings.Split(string(cfg), "\n") {
		trimmed := strings.TrimSpace(line)
		lower := strings.ToLower(trimmed)
		if strings.HasPrefix(lower, "hookspath") || strings.HasPrefix(lower, "fsmonitor") || strings.HasPrefix(lower, "fsmontior") {
			_ = markGitShapeDegraded(jobDir)
			return fmt.Errorf("git shape degraded: config sets %q; external hooks and fsmonitor are not served", trimmed)
		}
	}
	return nil
}

// markGitShapeDegraded writes the job-dir marker (the classification's
// source of truth, like wslock_busy); the workspace is never a control-plane
// scratch surface.
func markGitShapeDegraded(jobDir string) error {
	return jobstore.WriteGitShapeDegradedDir(jobDir)
}

func shortHash(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}
