//go:build !windows

package supervisor

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/tphakala/agy-mcp/v2/internal/jobstore"
	"github.com/tphakala/agy-mcp/v2/internal/policy"
)

func TestPreReleaseChecksMarksJobNotWorkspace(t *testing.T) {
	root := t.TempDir()
	jobDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".git", "config"), []byte("[core]\n\thooksPath = /tmp\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := preReleaseChecks(jobstore.Meta{Cwd: root}, jobDir); err == nil {
		t.Fatal("unsafe Git shape was released")
	}
	if _, err := os.Stat(jobstore.GitShapeDegradedPath(jobDir)); err != nil {
		t.Fatalf("job marker absent: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, jobstore.GitShapeDegradedFile)); err == nil {
		t.Fatal("marker was written into the workspace")
	}
}

func TestPreReleaseChecksRejectsChangedHooks(t *testing.T) {
	root := t.TempDir()
	jobDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, ".agents"), 0o700); err != nil {
		t.Fatal(err)
	}
	hooks := filepath.Join(root, ".agents", "hooks.json")
	if err := os.WriteFile(hooks, []byte(`{"before":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	meta := jobstore.Meta{Cwd: root, HooksSHA256: policy.HooksDigest(root)}
	if err := preReleaseChecks(meta, jobDir); err != nil {
		t.Fatalf("unchanged hooks refused: %v", err)
	}
	if err := os.WriteFile(hooks, []byte(`{"after":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := preReleaseChecks(meta, jobDir); err == nil {
		t.Fatal("changed hooks were released")
	}
}

// TestPreReleaseChecksUsesExportRootOverWorkerViewCwd pins the served-root
// resolution (G2d): the re-validation reads the tree the manager recorded
// (meta.ExportRoot, the control-plane spelling), never the worker-view cwd
// (/workspace does not exist in the control plane's namespace - the old
// Cwd-only lookup silently checked nothing). It also pins the unconditional
// hooks comparison (a file that APPEARS after admission refuses, which the
// old recorded-digest-only guard missed) and the strict git shape of a
// vetted ExportRoot.
func TestPreReleaseChecksUsesExportRootOverWorkerViewCwd(t *testing.T) {
	root := t.TempDir()
	jobDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".git", "config"), []byte("[core]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The worker view spells /workspace, which does not exist here; the
	// served tree is the ExportRoot. No hooks file on either side: release.
	meta := jobstore.Meta{Cwd: "/workspace-nonexistent", ExportRoot: root}
	if err := preReleaseChecks(meta, jobDir); err != nil {
		t.Fatalf("clean tree refused: %v", err)
	}
	// A hooks file that appears after admission must refuse: the recorded
	// digest is empty and the on-disk digest is not.
	if err := os.MkdirAll(filepath.Join(root, ".agents"), 0o700); err != nil {
		t.Fatal(err)
	}
	hooks := filepath.Join(root, ".agents", "hooks.json")
	if err := os.WriteFile(hooks, []byte(`{"x":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := preReleaseChecks(meta, jobDir); err == nil {
		t.Fatal("hooks file that appeared after admission was released")
	}
	// Record the digest admission would have hashed: the unchanged tree
	// releases, and a later edit refuses (the contract the previous test
	// pins, re-checked on the ExportRoot path).
	meta.HooksSHA256 = policy.HooksDigest(root)
	if err := preReleaseChecks(meta, jobDir); err != nil {
		t.Fatalf("unchanged hooks refused: %v", err)
	}
	if err := os.WriteFile(hooks, []byte(`{"y":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := preReleaseChecks(meta, jobDir); err == nil {
		t.Fatal("changed hooks were released")
	}
	meta.HooksSHA256 = policy.HooksDigest(root)
	// Git shape on a vetted ExportRoot is strict: stripping .git under the
	// job degrades the shape and refuses (admission vetted a git workspace;
	// its absence at release time means the tree was stripped).
	if err := os.RemoveAll(filepath.Join(root, ".git")); err != nil {
		t.Fatal(err)
	}
	if err := preReleaseChecks(meta, jobDir); err == nil {
		t.Fatal("stripped .git on a vetted ExportRoot was released")
	}
	if _, err := os.Stat(jobstore.GitShapeDegradedPath(jobDir)); err != nil {
		t.Fatalf("git shape marker absent: %v", err)
	}
	// A cwd-only meta (old shape, no recorded ExportRoot) keeps the
	// historical lenient reading: no .git means nothing git to validate.
	plain := t.TempDir()
	if err := preReleaseChecks(jobstore.Meta{Cwd: plain}, t.TempDir()); err != nil {
		t.Fatalf("cwd-only tree without git refused: %v", err)
	}
}
