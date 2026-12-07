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
