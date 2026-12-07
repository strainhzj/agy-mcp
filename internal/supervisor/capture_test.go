//go:build !windows

package supervisor

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/tphakala/agy-mcp/v2/internal/gitproof"
	"github.com/tphakala/agy-mcp/v2/internal/jobstore"
)

func TestCaptureGenerationBaselineAndTerminal(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	gitPath, _ := exec.LookPath("git")
	source := t.TempDir()
	for _, args := range [][]string{{"init", "-q"}, {"config", "user.name", "test"}, {"config", "user.email", "test@example.com"}} {
		cmd := exec.Command("git", args...)
		cmd.Dir = source
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
	}
	if err := os.WriteFile(filepath.Join(source, "a"), []byte("before"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"add", "a"}, {"commit", "-qm", "seed"}} {
		cmd := exec.Command("git", args...)
		cmd.Dir = source
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
	}
	jobDir := t.TempDir()
	meta := jobstore.Meta{ID: "job-1", ExportRoot: source, GitPath: gitPath}
	baseline, err := captureGeneration(meta, jobDir, "baseline")
	if err != nil {
		t.Fatalf("baseline capture: %v", err)
	}
	if _, err := gitproof.ReadReceipt(baseline); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(source, "a"), []byte("after"), 0o644); err != nil {
		t.Fatal(err)
	}
	terminal, err := captureGeneration(meta, jobDir, "terminal")
	if err != nil {
		t.Fatalf("terminal capture: %v", err)
	}
	before, _ := gitproof.ReadReceipt(baseline)
	after, _ := gitproof.ReadReceipt(terminal)
	if before.ManifestSHA256 == after.ManifestSHA256 {
		t.Fatal("terminal capture did not observe the worktree change")
	}
}

func TestCaptureGenerationRequiresSafeCoordinates(t *testing.T) {
	meta := jobstore.Meta{ID: "../escape", ExportRoot: t.TempDir(), GitPath: "/usr/bin/git"}
	if _, err := captureGeneration(meta, t.TempDir(), "baseline"); err == nil {
		t.Fatal("unsafe job id accepted for capture")
	}
}
