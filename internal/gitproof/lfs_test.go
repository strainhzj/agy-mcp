//go:build !windows

package gitproof

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckSourceLFSShape(t *testing.T) {
	workspace := t.TempDir()
	attrs := filepath.Join(workspace, ".gitattributes")
	if err := os.WriteFile(attrs, []byte("*.bin filter=lfs diff=lfs merge=lfs -text\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CheckSourceLFS(workspace, ""); err == nil || !strings.Contains(err.Error(), "filter=lfs") {
		t.Fatalf("attributes LFS = %v", err)
	}
	if err := os.Remove(attrs); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workspace, ".lfsconfig"), []byte("[lfs]\nurl = https://lfs.test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CheckSourceLFS(workspace, ""); err == nil {
		t.Fatal(".lfsconfig accepted")
	}
}

func TestCheckSourceLFSScansInfoAttributes(t *testing.T) {
	workspace := t.TempDir()
	gitDir := filepath.Join(workspace, ".git")
	if err := os.MkdirAll(filepath.Join(gitDir, "info"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "info", "attributes"), []byte("*.bin filter=lfs\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CheckSourceLFS(workspace, gitDir); err == nil {
		t.Fatal(".git/info/attributes LFS rule was skipped")
	}
}

func TestCheckObjectClosureLFSFindsPointer(t *testing.T) {
	tg, source := newProofGit(t)
	pointer := "version https://git-lfs.github.com/spec/v1\noid sha256:" + strings.Repeat("a", 64) + "\nsize 123\n"
	if err := os.WriteFile(filepath.Join(source, "large.bin"), []byte(pointer), 0o644); err != nil {
		t.Fatal(err)
	}
	proofGit(t, source, "add", "large.bin")
	proofGit(t, source, "commit", "-qm", "pointer")
	snap, err := ReadSourceRefs(filepath.Join(source, ".git"))
	if err != nil {
		t.Fatal(err)
	}
	if err := tg.ImportRefs(snap); err != nil {
		t.Fatal(err)
	}
	if err := tg.CheckObjectClosureLFS(snap.HeadSymbol); err == nil || !strings.Contains(err.Error(), "LFS pointer") {
		t.Fatalf("closure LFS = %v", err)
	}
}

func TestIsLFSPointerRequiresCanonicalShape(t *testing.T) {
	valid := []byte("version https://git-lfs.github.com/spec/v1\noid sha256:" + strings.Repeat("a", 64) + "\nsize 1\n")
	if !IsLFSPointer(valid) {
		t.Fatal("canonical pointer not recognized")
	}
	for _, bad := range []string{"git-lfs is mentioned here", "version https://git-lfs.github.com/spec/v1\nsize 1\n", strings.Replace(string(valid), "/spec/v1", "/spec/v2", 1)} {
		if IsLFSPointer([]byte(bad)) {
			t.Fatalf("false positive: %q", bad)
		}
	}
}
