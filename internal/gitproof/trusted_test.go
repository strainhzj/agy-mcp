//go:build !windows

package gitproof

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func proofGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func proofRepo(t *testing.T) (string, string, string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	gitPath, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	proofGit(t, dir, "init", "-q")
	proofGit(t, dir, "config", "user.name", "source")
	proofGit(t, dir, "config", "user.email", "source@example.com")
	// Source-side executable configuration must never enter the private
	// gitdir or execute during trusted operations.
	hook := filepath.Join(dir, "poison-hook")
	if err := os.WriteFile(hook, []byte("#!/bin/sh\necho poisoned > \""+filepath.Join(dir, "hook-ran")+"\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	proofGit(t, dir, "config", "core.hooksPath", hook)
	proofGit(t, dir, "config", "filter.poison.clean", "sh -c 'echo poisoned'")
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("alpha\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	proofGit(t, dir, "add", "a.txt")
	proofGit(t, dir, "commit", "-qm", "source")
	proofGit(t, dir, "config", "core.hooksPath", hook)
	return gitPath, dir, filepath.Join(dir, ".git")
}

func newProofGit(t *testing.T) (*TrustedGit, string) {
	t.Helper()
	gitPath, source, sourceGit := proofRepo(t)
	private := filepath.Join(t.TempDir(), "private")
	home := t.TempDir()
	tg, err := InitPrivateGit(gitPath, private, home, sourceGit)
	if err != nil {
		t.Fatalf("InitPrivateGit: %v", err)
	}
	if err := tg.SetIndex(filepath.Join(sourceGit, "index")); err != nil {
		t.Fatalf("SetIndex: %v", err)
	}
	return tg, source
}

func TestPrivateGitRebuildsIndexTreeWithoutSourceConfig(t *testing.T) {
	tg, source := newProofGit(t)
	entries, err := tg.LSFiles()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(entries, []byte("100644")) || !bytes.Contains(entries, []byte("a.txt")) {
		t.Fatalf("ls-files = %q", entries)
	}
	// The source index is read-only; rebuilding its tree must produce the
	// source HEAD's tree, not execute the poisoned hook/filter.
	want := proofGit(t, source, "rev-parse", "HEAD^{tree}")
	got, err := tg.WriteTree()
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(got)) != want {
		t.Fatalf("rebuilt tree = %s, want %s", got, want)
	}
	if _, err := os.Stat(filepath.Join(source, "hook-ran")); err == nil {
		t.Fatal("source hook executed in the trusted layer")
	}
	cfg, err := os.ReadFile(filepath.Join(tg.gitDir, "config"))
	if err != nil || !bytes.Contains(cfg, []byte("hooksPath = /dev/null")) {
		t.Fatalf("private config = %q (%v)", cfg, err)
	}
	if _, err := os.Stat(filepath.Join(tg.gitDir, "hooks")); err == nil {
		t.Fatal("private gitdir acquired a hooks directory")
	}
}

func TestPrivateGitMkTreeAndDeterministicCommit(t *testing.T) {
	tg, source := newProofGit(t)
	blob := proofGit(t, source, "rev-parse", "HEAD:a.txt")
	tree, err := tg.MkTree([]byte("100644 blob " + blob + "\ta.txt\x00"))
	if err != nil {
		t.Fatal(err)
	}
	first, err := tg.CommitTree(strings.TrimSpace(string(tree)), "export")
	if err != nil {
		t.Fatal(err)
	}
	second, err := tg.CommitTree(strings.TrimSpace(string(tree)), "export")
	if err != nil || !bytes.Equal(first, second) {
		t.Fatalf("commit is not deterministic: %s vs %s (%v)", first, second, err)
	}
	if _, err := tg.VerifyOID(strings.TrimSpace(string(first))); err != nil {
		t.Fatalf("commit does not resolve: %v", err)
	}
}

func TestPrivateGitBundleRoundTrip(t *testing.T) {
	tg, _ := newProofGit(t)
	tree, err := tg.WriteTree()
	if err != nil {
		t.Fatal(err)
	}
	commit, err := tg.CommitTree(strings.TrimSpace(string(tree)), "export")
	if err != nil {
		t.Fatal(err)
	}
	if err := tg.WriteRef("refs/agy-export/index", strings.TrimSpace(string(commit))); err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(t.TempDir(), "export.bundle")
	if err := tg.BundleCreate(bundle); err != nil {
		t.Fatal(err)
	}
	if err := tg.BundleVerify(bundle); err != nil {
		t.Fatal(err)
	}
	gitPath, _, sourceGit := proofRepo(t)
	restored, err := InitPrivateGit(gitPath, filepath.Join(t.TempDir(), "restored"), t.TempDir(), sourceGit)
	if err != nil {
		t.Fatal(err)
	}
	if err := restored.FetchBundle(bundle); err != nil {
		t.Fatal(err)
	}
	refs, err := restored.ForEachRef()
	if err != nil || !bytes.Contains(refs, []byte("refs/agy-export/index")) {
		t.Fatalf("restored refs = %q (%v)", refs, err)
	}
	if err := restored.ReadTree(strings.TrimSpace(string(tree))); err != nil {
		t.Fatal(err)
	}
	got, err := restored.LSFiles()
	if err != nil || !bytes.Contains(got, []byte("a.txt")) {
		t.Fatalf("restored index = %q (%v)", got, err)
	}
}

func TestTrustedGitRejectsInvalidOperandsAndBoundsOutput(t *testing.T) {
	tg, _ := newProofGit(t)
	if _, err := tg.VerifyOID("--help"); err == nil {
		t.Fatal("invalid object id accepted")
	}
	if err := tg.ReadTree("../tree"); err == nil {
		t.Fatal("invalid tree accepted")
	}
	if _, err := tg.MkTree([]byte("100644 blob not-an-oid\ta\x00")); err == nil {
		t.Fatal("invalid mktree input accepted")
	}
	if err := tg.WriteRef("refs/heads/../../escape", strings.Repeat("1", 40)); err == nil {
		t.Fatal("path-traversing ref accepted")
	}
	tg.maxOut = 32
	_, capErr := tg.LSFiles()
	if capErr == nil || !strings.Contains(capErr.Error(), "exceeded") {
		t.Fatalf("output cap = %v", capErr)
	}
	tg.maxOut = MaxOutputBytes
	tg.timeout = time.Nanosecond
	if _, err := tg.WriteTree(); err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("timeout = %v", err)
	}
}

func TestTrustedGitCatFile(t *testing.T) {
	tg, source := newProofGit(t)
	oid := proofGit(t, source, "rev-parse", "HEAD:a.txt")
	blob, err := tg.CatFile(oid)
	if err != nil || string(blob) != "alpha\n" {
		t.Fatalf("blob = %q (%v)", blob, err)
	}
	header, err := tg.CatFileCheck(oid)
	if err != nil || !strings.Contains(string(header), " blob ") {
		t.Fatalf("batch-check = %q (%v)", header, err)
	}
}

func TestTrustedGitEnvironmentIsPositiveAllowlist(t *testing.T) {
	tg, _ := newProofGit(t)
	t.Setenv("AGY_MCP_HTTP_TOKEN", "must-not-leak")
	t.Setenv("GIT_DIR", "/source/repository")
	for _, kv := range tg.baseEnv() {
		if strings.Contains(kv, "must-not-leak") || kv == "GIT_DIR=/source/repository" {
			t.Fatalf("ambient value entered trusted environment: %q", kv)
		}
	}
	joined := strings.Join(tg.baseEnv(), "\n")
	for _, want := range []string{"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_NO_REPLACE_OBJECTS=1", "GIT_TERMINAL_PROMPT=0"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("trusted environment lacks %q", want)
		}
	}
}
