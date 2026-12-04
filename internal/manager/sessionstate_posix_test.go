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
