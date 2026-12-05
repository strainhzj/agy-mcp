//go:build linux || darwin

package manager

import (
	"os"
	"path/filepath"
	"testing"
)

// TestCopyWhitelistedTreeDoesNotFollowWorkerSymlinks pins the capture-channel
// trust boundary: a worker can plant a symlink under an allowed directory,
// but the control plane must not follow it and copy /seed credentials into
// the session store. Removing the non-regular check in copyWhitelistedTree
// turns this red.
func TestCopyWhitelistedTreeDoesNotFollowWorkerSymlinks(t *testing.T) {
	src := t.TempDir()
	secret := filepath.Join(t.TempDir(), "oauth-token")
	if err := os.WriteFile(secret, []byte("credential"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(src, "antigravity-cli", "conversations")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(dir, "stolen.db")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	dst := t.TempDir()
	if _, err := copyWhitelistedTree(src, dst); err != nil {
		t.Fatalf("copy: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(dst, "antigravity-cli", "conversations", "stolen.db")); !os.IsNotExist(err) {
		t.Fatalf("worker symlink was copied/followed: %v", err)
	}
}

// TestCopyWhitelistedTreeWritesOwnerOnly pins the capture store's permission:
// every promoted file lands 0600 and every created directory 0700, whatever
// the worker's capture carried. The outbox is written by the worker, so its
// modes are attacker controlled on a protected deployment; the store must not
// inherit them. Staging the source looser than the contract (0644/0755) makes
// the assertion read the copier's own mode, not an inherited one, so removing
// the explicit 0o600 in copyWhitelistedTree turns this red.
func TestCopyWhitelistedTreeWritesOwnerOnly(t *testing.T) {
	src := t.TempDir()
	dir := filepath.Join(src, "antigravity-cli", "conversations")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "a.db"), []byte("data"), 0o644); err != nil {
		t.Fatal(err)
	}
	dst := t.TempDir()
	if _, err := copyWhitelistedTree(src, dst); err != nil {
		t.Fatalf("copy: %v", err)
	}
	dirInfo, err := os.Stat(filepath.Join(dst, "antigravity-cli", "conversations"))
	if err != nil {
		t.Fatalf("stat promoted dir: %v", err)
	}
	if dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("promoted dir perm = %o, want 700", dirInfo.Mode().Perm())
	}
	fileInfo, err := os.Stat(filepath.Join(dst, "antigravity-cli", "conversations", "a.db"))
	if err != nil {
		t.Fatalf("stat promoted file: %v", err)
	}
	if fileInfo.Mode().Perm() != 0o600 {
		t.Fatalf("promoted file perm = %o, want 600", fileInfo.Mode().Perm())
	}
}
