//go:build !windows

package gitproof

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func gitForProofTest(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func TestValidateRealGitIndex(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := t.TempDir()
	gitForProofTest(t, dir, "init", "-q")
	if err := os.WriteFile(filepath.Join(dir, "empty"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "script"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	gitForProofTest(t, dir, "add", "empty", "script")
	entries, err := ValidateIndex(filepath.Join(dir, ".git", "index"))
	if err != nil {
		t.Fatalf("real Git index refused: %v", err)
	}
	if len(entries) != 2 || entries[0].Path != "empty" || entries[1].Path != "script" || entries[1].Mode != "100755" {
		t.Fatalf("real entries = %+v", entries)
	}
}

func TestValidateRealGitSplitIndexRefused(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := t.TempDir()
	gitForProofTest(t, dir, "init", "-q")
	if err := os.WriteFile(filepath.Join(dir, "a"), []byte("a"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitForProofTest(t, dir, "add", "a")
	gitForProofTest(t, dir, "update-index", "--split-index")
	if _, err := ValidateIndex(filepath.Join(dir, ".git", "index")); err == nil || !strings.Contains(err.Error(), "LINK") {
		t.Fatalf("real split index = %v, want LINK refusal", err)
	}
}

func TestValidateRealGitSparseIndexRefused(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := t.TempDir()
	gitForProofTest(t, dir, "init", "-q")
	if err := os.WriteFile(filepath.Join(dir, "a"), []byte("a"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitForProofTest(t, dir, "add", "a")
	sparse := exec.Command("git", "update-index", "--sparse-index")
	sparse.Dir = dir
	if out, err := sparse.CombinedOutput(); err != nil {
		t.Skipf("this Git cannot create a sparse-directory index: %v: %s", err, out)
	}
	if _, err := ValidateIndex(filepath.Join(dir, ".git", "index")); err == nil {
		t.Fatal("real sparse-directory index was accepted")
	}
}
