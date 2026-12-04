package jobstore

import (
	"os"
	"path/filepath"
	"testing"
)

// TestRemoveSessionStateRemovesEmptyHandleDir pins the E8 cleanup contract:
// after the record and captured state are gone, the per-handle directory must
// not accumulate as an empty shell. Removing the parent cleanup in
// RemoveSessionState turns this red.
func TestRemoveSessionStateRemovesEmptyHandleDir(t *testing.T) {
	stateDir := t.TempDir()
	const handle = "ah11111111111111111111111111111111"
	dir, err := SessionStateDir(stateDir, handle)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "session.db"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RemoveSessionState(stateDir, handle); err != nil {
		t.Fatalf("RemoveSessionState: %v", err)
	}
	parent := filepath.Dir(dir)
	if _, err := os.Stat(parent); !os.IsNotExist(err) {
		t.Fatalf("empty per-handle directory survived cleanup: %v", err)
	}
}

// TestRemoveSessionStateKeepsNonEmptyHandleDir pins the conservative half:
// unexpected files are not deleted blindly. Captured state is removed, but a
// parent containing operator/unknown files remains for inspection.
func TestRemoveSessionStateKeepsNonEmptyHandleDir(t *testing.T) {
	stateDir := t.TempDir()
	const handle = "ah22222222222222222222222222222222"
	dir, err := SessionStateDir(stateDir, handle)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	parent := filepath.Dir(dir)
	note := filepath.Join(parent, "operator-note")
	if err := os.WriteFile(note, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RemoveSessionState(stateDir, handle); err != nil {
		t.Fatalf("RemoveSessionState: %v", err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("captured state survived cleanup: %v", err)
	}
	if _, err := os.Stat(note); err != nil {
		t.Fatalf("unexpected parent file was deleted: %v", err)
	}
}
