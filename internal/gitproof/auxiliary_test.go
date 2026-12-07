//go:build !windows

package gitproof

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestBuildAuxiliaryDiffIsUntrustedAndObservesWorktree(t *testing.T) {
	bwrap, err := exec.LookPath("bwrap")
	if err != nil {
		t.Skip("bwrap not installed")
	}
	probe := exec.Command(bwrap, "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--unshare-net", "--", "/bin/true")
	if err := probe.Run(); err != nil {
		t.Skipf("bwrap namespaces unavailable: %v", err)
	}
	tg, source := newProofGit(t)
	if err := os.WriteFile(filepath.Join(source, "a.txt"), []byte("changed\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	diff, err := BuildAuxiliaryDiff(bwrap, tg.git, tg, source, t.TempDir())
	if err != nil {
		t.Fatalf("sandbox diff: %v", err)
	}
	if !diff.Untrusted || diff.SHA256 != SHA256Hex(diff.Diff) || !strings.Contains(string(diff.Diff), "changed") {
		t.Fatalf("auxiliary diff = %+v", diff)
	}
	path := filepath.Join(t.TempDir(), "aux.json")
	if err := WriteAuxiliaryDiff(path, diff); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(body), `"untrusted":true`) {
		t.Fatalf("auxiliary metadata = %q (%v)", body, err)
	}
}

func TestWriteAuxiliaryDiffRejectsTrustedLabel(t *testing.T) {
	path := filepath.Join(t.TempDir(), "aux.json")
	if err := WriteAuxiliaryDiff(path, AuxiliaryDiff{Untrusted: false, SHA256: SHA256Hex(nil), Size: 0}); err == nil {
		t.Fatal("auxiliary artifact accepted a trusted label")
	}
}
