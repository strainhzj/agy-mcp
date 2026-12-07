//go:build linux

package opsd

import (
	"os"
	"path/filepath"
	"strings"
)

// CgroupDomainEmpty checks every cgroup below root for processes. The kernel's
// cgroup v2 interface has no populated field on this host (MEASURED, W0-8), so
// cgroup.procs is the authoritative emptiness signal.
func CgroupDomainEmpty(root string) (bool, error) {
	if _, err := os.Stat(root); err != nil {
		if os.IsNotExist(err) {
			return true, nil // no worker group was ever created
		}
		return false, err
	}
	empty := true
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if !entry.IsDir() {
			return nil
		}
		b, err := os.ReadFile(filepath.Join(path, "cgroup.procs"))
		if err != nil {
			return err
		}
		if strings.TrimSpace(string(b)) != "" {
			empty = false
		}
		return nil
	})
	if err != nil {
		return false, err
	}
	return empty, nil
}
