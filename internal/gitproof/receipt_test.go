//go:build !windows

package gitproof

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReceiptAndEmptyRestoreDrill(t *testing.T) {
	gitPath, source, sourceGit := proofRepo(t)
	tg, err := InitPrivateGit(gitPath, filepath.Join(t.TempDir(), "export"), t.TempDir(), sourceGit)
	if err != nil {
		t.Fatal(err)
	}
	if err := tg.SetIndex(filepath.Join(sourceGit, "index")); err != nil {
		t.Fatal(err)
	}
	snap, err := ReadSourceRefs(sourceGit)
	if err != nil {
		t.Fatal(err)
	}
	if err := tg.ImportRefs(snap); err != nil {
		t.Fatal(err)
	}
	exported, err := tg.ExportIndex("index export")
	if err != nil {
		t.Fatal(err)
	}
	bundlePath := filepath.Join(t.TempDir(), "export.bundle")
	if err := tg.BundleCreate(bundlePath); err != nil {
		t.Fatal(err)
	}
	bundle, err := os.ReadFile(bundlePath)
	if err != nil {
		t.Fatal(err)
	}
	manifest := []byte("raw manifest bytes\n")
	receipt, err := NewReceipt("epoch-1", snap, exported, manifest, bundle, "")
	if err != nil {
		t.Fatal(err)
	}
	receiptPath := filepath.Join(t.TempDir(), "receipt.json")
	if err := WriteReceipt(receiptPath, receipt); err != nil {
		t.Fatal(err)
	}
	loaded, err := ReadReceipt(receiptPath)
	if err != nil || loaded.IndexTree != exported.Tree || loaded.ManifestSHA256 != SHA256Hex(manifest) {
		t.Fatalf("receipt round trip = %+v (%v)", loaded, err)
	}
	restoreDir := filepath.Join(t.TempDir(), "restore")
	if err := RestoreDrill(gitPath, restoreDir, t.TempDir(), bundlePath, receipt); err != nil {
		t.Fatalf("empty restore drill: %v", err)
	}
	if _, err := os.Stat(filepath.Join(restoreDir, "objects", "info", "alternates")); err == nil {
		t.Fatal("empty restore acquired a source alternate")
	}
	entries, err := os.ReadFile(filepath.Join(restoreDir, "export-index"))
	if err != nil || !strings.Contains(string(entries), "a.txt") {
		t.Fatalf("restored index = %q (%v)", entries, err)
	}
	check, err := InitEmptyPrivateGit(gitPath, restoreDir, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	tree, err := check.WriteTree()
	if err != nil || strings.TrimSpace(string(tree)) != receipt.IndexTree {
		t.Fatalf("restored tree = %q (%v), want %s", tree, err, receipt.IndexTree)
	}
	_ = source
}

func TestRestoreDrillRejectsTamperedBundle(t *testing.T) {
	gitPath, _, _ := proofRepo(t)
	// A minimal valid bundle is unnecessary: the hash check must reject
	// before Git is invoked, which also proves artifact identity is not
	// confused with logical receipt equality.
	bundle := filepath.Join(t.TempDir(), "bundle")
	if err := os.WriteFile(bundle, []byte("not the receipted bundle"), 0o600); err != nil {
		t.Fatal(err)
	}
	receipt := Receipt{Version: ReceiptVersion, BundleSHA256: SHA256Hex([]byte("different"))}
	if err := RestoreDrill(gitPath, t.TempDir(), t.TempDir(), bundle, receipt); err == nil || !strings.Contains(err.Error(), "hash") {
		t.Fatalf("tampered bundle = %v", err)
	}
}
