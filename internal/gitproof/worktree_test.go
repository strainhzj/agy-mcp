//go:build !windows

package gitproof

import (
	"archive/tar"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWorktreeExportRestoreAndVerify(t *testing.T) {
	source := t.TempDir()
	if err := os.MkdirAll(filepath.Join(source, "dir", "empty"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(source, "dir", "a.txt"), []byte("alpha\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(source, "root"), []byte("root"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(source, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(source, ".git", "config"), []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	tarPath := filepath.Join(out, "worktree.tar")
	manifestPath := filepath.Join(out, "manifest.json")
	_, err := ExportWorktree(source, tarPath, manifestPath, WorktreeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := ReadWorktreeManifest(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyWorktree(source, loaded); err != nil {
		t.Fatalf("verify exported tree: %v", err)
	}
	restored := filepath.Join(out, "restored")
	if err := RestoreWorktree(tarPath, restored); err != nil {
		t.Fatalf("restore: %v", err)
	}
	if err := VerifyWorktree(restored, loaded); err != nil {
		t.Fatalf("restored tree differs: %v", err)
	}
	if _, err := os.Stat(filepath.Join(restored, ".git")); err == nil {
		t.Fatal(".git entered the worktree tar")
	}
	if err := os.WriteFile(filepath.Join(source, "root"), []byte("changed"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := VerifyWorktree(source, loaded); err == nil {
		t.Fatal("content change was not detected")
	}
}

func TestWorktreeCopyDereferencesHardlinks(t *testing.T) {
	source := t.TempDir()
	if err := os.WriteFile(filepath.Join(source, "a"), []byte("same"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(source, "a"), filepath.Join(source, "b")); err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	if _, err := ExportWorktree(source, filepath.Join(out, "x.tar"), filepath.Join(out, "x.json"), WorktreeOptions{}); err != nil {
		t.Fatalf("copy export refused hard links: %v", err)
	}
	restored := filepath.Join(out, "restored")
	if err := RestoreWorktree(filepath.Join(out, "x.tar"), restored); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"a", "b"} {
		info, err := os.Stat(filepath.Join(restored, name))
		if err != nil || linkCount(info.Sys()) != 1 {
			t.Fatalf("restored %s was not materialized independently", name)
		}
	}
	if _, err := ExportWorktree(source, filepath.Join(out, "y.tar"), filepath.Join(out, "y.json"), WorktreeOptions{RejectHardlinks: true}); err == nil {
		t.Fatal("live export accepted multiply-linked files")
	}
}

func TestWorktreeSymlinkPolicy(t *testing.T) {
	source := t.TempDir()
	target := t.TempDir()
	if err := os.WriteFile(filepath.Join(target, "secret"), []byte("outside"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(source, "escape")); err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	manifest, err := ExportWorktree(source, filepath.Join(out, "x.tar"), filepath.Join(out, "x.json"), WorktreeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(manifest.StrippedSymlinks) != 1 || manifest.StrippedSymlinks[0] != "escape" {
		t.Fatalf("stripped symlinks = %v", manifest.StrippedSymlinks)
	}
	if err := RestoreWorktree(filepath.Join(out, "x.tar"), filepath.Join(out, "restored")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(out, "restored", "escape")); err == nil {
		t.Fatal("stripped symlink entered the restore")
	}
	if _, err := ExportWorktree(source, filepath.Join(out, "y.tar"), filepath.Join(out, "y.json"), WorktreeOptions{RejectSymlinks: true}); err == nil {
		t.Fatal("strict symlink policy accepted a symlink")
	}
}

func writeTestTar(t *testing.T, headers []*tar.Header, bodies [][]byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "input.tar")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(f)
	for i, h := range headers {
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if len(bodies[i]) > 0 {
			if _, err := tw.Write(bodies[i]); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRestoreWorktreeRejectsUnsafeArchives(t *testing.T) {
	tests := map[string]*tar.Header{
		"traversal": {Name: "../escape", Typeflag: tar.TypeReg, Mode: 0o600},
		"absolute":  {Name: "/escape", Typeflag: tar.TypeReg, Mode: 0o600},
		"git":       {Name: ".git/config", Typeflag: tar.TypeReg, Mode: 0o600},
		"symlink":   {Name: "link", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"},
		"hardlink":  {Name: "link", Typeflag: tar.TypeLink, Linkname: "/etc/passwd"},
		"device":    {Name: "dev", Typeflag: tar.TypeChar},
		"backslash": {Name: `dir\escape`, Typeflag: tar.TypeReg, Mode: 0o600},
	}
	for name, header := range tests {
		t.Run(name, func(t *testing.T) {
			path := writeTestTar(t, []*tar.Header{header}, [][]byte{nil})
			if err := RestoreWorktree(path, filepath.Join(t.TempDir(), "restore")); err == nil {
				t.Fatalf("unsafe archive %s was accepted", name)
			}
		})
	}
}

func TestReadWorktreeManifestRejectsDuplicateAndUnknownFields(t *testing.T) {
	for _, body := range []string{
		`{"version":1,"version":1,"entries":[]}`,
		`{"version":1,"entries":[],"foreign":true}`,
		`{"version":1,"entries":[{"path":"../x","type":"file","mode":420,"size":0,"sha256":"` + strings.Repeat("a", 64) + `"}]}`,
	} {
		path := filepath.Join(t.TempDir(), "manifest.json")
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadWorktreeManifest(path); err == nil {
			t.Fatalf("unsafe manifest accepted: %s", body)
		}
	}
}
