// Workspace admission checks shared by the manager (which decides) and the
// supervisor (which re-verifies before release): the flood gate's space half
// and the hooks identity the admission records (design sections 4.3, 4.4-6
// and 4.0-9).
package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// HooksDigest computes the SHA-256 of root's .agents/hooks.json; empty when
// the file does not exist (the common shape). The manager records the digest
// at admission and the supervisor re-checks it before the worker is released,
// so the file the admission vetted is byte-for-byte the file the worker's
// startup loads (the late-load window itself was measured closed on agy
// 1.5.25, W0-1).
func HooksDigest(root string) string {
	b, err := os.ReadFile(filepath.Join(root, ".agents", "hooks.json"))
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// WorkspaceFreeBytes reports the free bytes on the filesystem holding root.
func WorkspaceFreeBytes(root string) (uint64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(root, &st); err != nil {
		return 0, err
	}
	return uint64(st.Bavail) * uint64(st.Bsize), nil
}

// AdmissionDiskCheck enforces the flood gate's space half (design section
// 4.4-6): the served tree's filesystem must hold at least minFree free bytes,
// or the write admission refuses. Called under the admission mutex.
func AdmissionDiskCheck(root string, minFree uint64) error {
	free, err := WorkspaceFreeBytes(root)
	if err != nil {
		return fmt.Errorf("workspace admission: statfs %s: %w", root, err)
	}
	if free < minFree {
		return fmt.Errorf("workspace admission: only %d bytes free on %s (threshold %d); write admission refused until space is freed", free, root, minFree)
	}
	return nil
}
