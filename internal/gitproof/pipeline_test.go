//go:build !windows

package gitproof

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func cleanPipelineRepo(t *testing.T) (string, string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	gitPath, _ := exec.LookPath("git")
	source := t.TempDir()
	proofGit(t, source, "init", "-q")
	proofGit(t, source, "config", "user.name", "source")
	proofGit(t, source, "config", "user.email", "source@example.com")
	if err := os.MkdirAll(filepath.Join(source, "dir"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(source, "dir", "a.txt"), []byte("alpha\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(source, "root"), []byte("root\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	proofGit(t, source, "add", ".")
	proofGit(t, source, "commit", "-qm", "source")
	proofGit(t, source, "branch", "topic")
	return gitPath, source
}

func pipelineOptions(t *testing.T) ExportOptions {
	t.Helper()
	gitPath, source := cleanPipelineRepo(t)
	parent := t.TempDir()
	return ExportOptions{
		GitPath: gitPath, SourceRoot: source,
		OutputDir:  filepath.Join(parent, "generation"),
		ScratchDir: filepath.Join(parent, "scratch"),
		Epoch:      "epoch-1", CommitMessage: "index export",
	}
}

func TestExportAndRestoreSnapshot(t *testing.T) {
	opts := pipelineOptions(t)
	result, err := ExportSnapshot(opts)
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	if _, err := ReadReceipt(result.ReceiptPath); err != nil {
		t.Fatal(err)
	}
	destination := filepath.Join(t.TempDir(), "restored")
	if err := RestoreSnapshot(opts.GitPath, result.BundlePath, result.TarPath, result.ManifestPath, result.ReceiptPath, destination); err != nil {
		t.Fatalf("restore snapshot: %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(destination, "worktree", "dir", "a.txt")); err != nil || string(b) != "alpha\n" {
		t.Fatalf("restored worktree = %q (%v)", b, err)
	}
	if _, err := os.Stat(filepath.Join(destination, "worktree", ".git")); err == nil {
		t.Fatal("worktree restore included .git")
	}
}

func TestRefreshSnapshotNoDriftAndDiscard(t *testing.T) {
	opts := pipelineOptions(t)
	if _, err := ExportSnapshot(opts); err != nil {
		t.Fatal(err)
	}
	refresh := RefreshOptions{ExportOptions: opts, ExistingDir: opts.OutputDir}
	if _, err := RefreshSnapshot(refresh); err != nil {
		t.Fatalf("no-drift refresh: %v", err)
	}
	if err := os.WriteFile(filepath.Join(opts.SourceRoot, "root"), []byte("changed\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := RefreshSnapshot(refresh); err == nil || !strings.Contains(err.Error(), "refresh refused") {
		t.Fatalf("worktree drift = %v, want refusal", err)
	}
	refresh.DiscardWorkspace = true
	if _, err := RefreshSnapshot(refresh); err != nil {
		t.Fatalf("explicit discard refresh: %v", err)
	}
	manifest, err := ReadWorktreeManifest(filepath.Join(opts.OutputDir, ManifestArtifact))
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyWorktree(opts.SourceRoot, manifest); err != nil {
		t.Fatalf("refreshed worktree differs: %v", err)
	}
}

func TestRefreshSnapshotRefusesGitDriftEvenWithDiscard(t *testing.T) {
	opts := pipelineOptions(t)
	if _, err := ExportSnapshot(opts); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(opts.SourceRoot, "root"), []byte("changed\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	proofGit(t, opts.SourceRoot, "add", "root")
	proofGit(t, opts.SourceRoot, "commit", "-qm", "change")
	_, err := RefreshSnapshot(RefreshOptions{ExportOptions: opts, ExistingDir: opts.OutputDir, DiscardWorkspace: true})
	if err == nil || !strings.Contains(err.Error(), "refresh refused") {
		t.Fatalf("git drift with discard = %v, want refusal", err)
	}
}

func TestExportSnapshotRefusesSourceConfigHooks(t *testing.T) {
	opts := pipelineOptions(t)
	proofGit(t, opts.SourceRoot, "config", "core.hooksPath", "/tmp")
	if _, err := ExportSnapshot(opts); err == nil || !strings.Contains(err.Error(), "forbidden") {
		t.Fatalf("source hooksPath = %v, want refusal", err)
	}
}

func TestExportSnapshotChecksExpectedHooksIdentity(t *testing.T) {
	opts := pipelineOptions(t)
	if err := os.MkdirAll(filepath.Join(opts.SourceRoot, ".agents"), 0o700); err != nil {
		t.Fatal(err)
	}
	hooks := filepath.Join(opts.SourceRoot, ".agents", "hooks.json")
	if err := os.WriteFile(hooks, []byte(`{"admission":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	opts.ExpectedHooksSHA256 = SHA256Hex([]byte(`{"admission":{}}`))
	if _, err := ExportSnapshot(opts); err != nil {
		t.Fatalf("matching hooks identity refused: %v", err)
	}
	opts.OutputDir = filepath.Join(filepath.Dir(opts.OutputDir), "generation-2")
	opts.ScratchDir = filepath.Join(filepath.Dir(opts.ScratchDir), "scratch-2")
	opts.ExpectedHooksSHA256 = SHA256Hex([]byte(`{"different":{}}`))
	if _, err := ExportSnapshot(opts); err == nil || !strings.Contains(err.Error(), "hooks identity") {
		t.Fatalf("changed hooks identity = %v, want refusal", err)
	}
}

func TestExportSnapshotAuxiliaryFailureIsNonFatal(t *testing.T) {
	opts := pipelineOptions(t)
	opts.Auxiliary = true
	opts.BwrapPath = "/nonexistent/bwrap"
	result, err := ExportSnapshot(opts)
	if err != nil {
		t.Fatalf("auxiliary failure blocked trusted export: %v", err)
	}
	if result.AuxiliaryWarning == "" || result.AuxiliaryPath != "" || result.Receipt.AuxSHA256 != "" {
		t.Fatalf("auxiliary warning contract = %+v", result)
	}
	if _, err := ReadReceipt(result.ReceiptPath); err != nil {
		t.Fatal(err)
	}
}
