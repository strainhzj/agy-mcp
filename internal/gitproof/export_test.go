//go:build !windows

package gitproof

import (
	"bytes"
	"crypto/sha1"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExportIndexRebuildsNestedTreeFromEntries(t *testing.T) {
	tg, source := newProofGit(t)
	if err := os.MkdirAll(filepath.Join(source, "dir", "nested"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(source, "dir", "nested", "b.txt"), []byte("beta\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(source, "root.sh"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	proofGit(t, source, "add", ".")
	proofGit(t, source, "commit", "-qm", "nested")
	if err := tg.SetIndex(filepath.Join(source, ".git", "index")); err != nil {
		t.Fatal(err)
	}
	want := proofGit(t, source, "write-tree")
	exported, err := tg.ExportIndex("index export")
	if err != nil {
		t.Fatal(err)
	}
	if exported.Tree != want {
		t.Fatalf("entry-rebuilt tree = %s, want %s", exported.Tree, want)
	}
	if len(exported.Entries) != 4 {
		t.Fatalf("entries = %+v", exported.Entries)
	}
	again, err := tg.ExportIndex("index export")
	if err != nil || again.Commit != exported.Commit {
		t.Fatalf("synthetic index commit is not deterministic: %s vs %s (%v)", again.Commit, exported.Commit, err)
	}
}

func TestExportIndexIgnoresForgedTreeExtension(t *testing.T) {
	tg, source := newProofGit(t)
	indexPath := filepath.Join(source, ".git", "index")
	original, err := os.ReadFile(indexPath)
	if err != nil {
		t.Fatal(err)
	}
	body := append([]byte(nil), original[:len(original)-sha1.Size]...)
	// A syntactically valid TREE extension naming an object that is not the
	// staged tree. The entry rebuild must ignore it completely.
	forged := append([]byte("TREE"), 0, 0, 0, 40)
	forged = append(forged, []byte(strings.Repeat("f", 40))...)
	body = append(body, forged...)
	sum := sha1.Sum(body)
	forgedIndex := append(body, sum[:]...)
	if err := os.WriteFile(indexPath, forgedIndex, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := tg.SetIndex(indexPath); err != nil {
		t.Fatalf("validated index with TREE extension refused: %v", err)
	}
	want := proofGit(t, source, "write-tree")
	exported, err := tg.ExportIndex("index export")
	if err != nil || exported.Tree != want {
		t.Fatalf("forged cache-tree changed export: tree=%s want=%s err=%v", exported.Tree, want, err)
	}
}

func TestReadAndImportSourceRefs(t *testing.T) {
	tg, source := newProofGit(t)
	proofGit(t, source, "branch", "topic")
	proofGit(t, source, "tag", "-a", "v1", "-m", "tag")
	proofGit(t, source, "pack-refs", "--all")
	sourceGit := filepath.Join(source, ".git")
	snap, err := ReadSourceRefs(sourceGit)
	if err != nil {
		t.Fatal(err)
	}
	if snap.HeadSymbol != "refs/heads/master" && snap.HeadSymbol != "refs/heads/main" {
		t.Fatalf("HEAD symbol = %q", snap.HeadSymbol)
	}
	if _, ok := snap.Refs["refs/heads/topic"]; !ok {
		t.Fatalf("packed refs missing topic: %+v", snap.Refs)
	}
	if _, ok := snap.Refs["refs/tags/v1"]; !ok {
		t.Fatalf("packed refs missing tag: %+v", snap.Refs)
	}
	if err := tg.ImportRefs(snap); err != nil {
		t.Fatal(err)
	}
	refs, err := tg.ForEachRef()
	if err != nil || !bytes.Contains(refs, []byte("refs/heads/topic")) || !bytes.Contains(refs, []byte("refs/tags/v1")) {
		t.Fatalf("imported refs = %q (%v)", refs, err)
	}
	head, err := os.ReadFile(filepath.Join(tg.gitDir, "HEAD"))
	if err != nil || string(head) != "ref: "+snap.HeadSymbol+"\n" {
		t.Fatalf("imported HEAD = %q (%v)", head, err)
	}
}

func TestReadSourceRefsDetachedHeadAndReservedNamespace(t *testing.T) {
	_, source, sourceGit := proofRepo(t)
	proofGit(t, source, "checkout", "--detach", "-q")
	head := proofGit(t, source, "rev-parse", "HEAD")
	if err := os.WriteFile(filepath.Join(sourceGit, "HEAD"), []byte(head+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	snap, err := ReadSourceRefs(sourceGit)
	if err != nil || snap.HeadSymbol != "" || snap.HeadOID != head {
		t.Fatalf("detached HEAD = %+v (%v)", snap, err)
	}
	if err := os.MkdirAll(filepath.Join(sourceGit, "refs", "agy-export"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sourceGit, "refs", "agy-export", "index"), []byte(head+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadSourceRefs(sourceGit); err == nil || !strings.Contains(err.Error(), "reserved") {
		t.Fatalf("reserved namespace = %v", err)
	}
}

func TestImportRefsRejectsMissingObjectBeforePublishing(t *testing.T) {
	tg, source := newProofGit(t)
	existing := proofGit(t, source, "rev-parse", "HEAD")
	missing := strings.Repeat("2", 40)
	err := tg.ImportRefs(RefSnapshot{
		Refs: map[string]string{
			"refs/heads/good": existing,
			"refs/heads/bad":  missing,
		},
		HeadSymbol: "refs/heads/good",
	})
	if err == nil {
		t.Fatal("missing object accepted")
	}
	if _, err := os.Stat(filepath.Join(tg.gitDir, "refs", "heads", "good")); err == nil {
		t.Fatal("a ref was published before all objects were verified")
	}
}

func TestParseLSFilesRejectsConflictsAndBadProtocol(t *testing.T) {
	for _, raw := range []string{
		"100644 1111111111111111111111111111111111111111 1\ta\x00",
		"100644 1111111111111111111111111111111111111111 0\ta",
		"100644 not-an-oid 0\ta\x00",
		"100644 1111111111111111111111111111111111111111 0\t../a\x00",
	} {
		if _, err := ParseLSFiles([]byte(raw)); err == nil {
			t.Fatalf("accepted malformed ls-files %q", raw)
		}
	}
}

func TestReadPackedRefsRejectsMalformedLine(t *testing.T) {
	_, _, sourceGit := proofRepo(t)
	path := filepath.Join(sourceGit, "packed-refs")
	if err := os.WriteFile(path, []byte("# pack-refs with: peeled\nnot-an-oid refs/heads/x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadSourceRefs(sourceGit); err == nil {
		t.Fatal("malformed packed refs accepted")
	}
}

func TestReadSourceRefsResolvesRemoteHeadSymbolicRef(t *testing.T) {
	_, source, sourceGit := proofRepo(t)
	head := proofGit(t, source, "rev-parse", "HEAD")
	remote := filepath.Join(sourceGit, "refs", "remotes", "origin")
	if err := os.MkdirAll(remote, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(remote, "main"), []byte(head+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(remote, "HEAD"), []byte("ref: refs/remotes/origin/main\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	snap, err := ReadSourceRefs(sourceGit)
	if err != nil {
		t.Fatal(err)
	}
	if snap.Refs["refs/remotes/origin/HEAD"] != head {
		t.Fatalf("symbolic remote HEAD = %+v", snap.Refs)
	}
}

func TestReadSourceRefsLooseOverridesPacked(t *testing.T) {
	_, source, sourceGit := proofRepo(t)
	oldOID := proofGit(t, source, "rev-parse", "HEAD")
	if err := os.WriteFile(filepath.Join(sourceGit, "packed-refs"), []byte("# pack-refs with: peeled\n"+oldOID+" refs/remotes/origin/main\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	remote := filepath.Join(sourceGit, "refs", "remotes", "origin")
	if err := os.MkdirAll(remote, 0o700); err != nil {
		t.Fatal(err)
	}
	// A different syntactically valid id is enough to prove precedence; the
	// import verifies object existence later, while this test targets reading.
	newOID := strings.Repeat("b", 40)
	if err := os.WriteFile(filepath.Join(remote, "main"), []byte(newOID+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	snap, err := ReadSourceRefs(sourceGit)
	if err != nil {
		t.Fatal(err)
	}
	if snap.Refs["refs/remotes/origin/main"] != newOID {
		t.Fatalf("packed ref overrode loose ref: %+v", snap.Refs)
	}
}
