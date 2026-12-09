//go:build linux

package manager

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/tphakala/agy-mcp/v2/internal/wslock"
)

// delegatedJobsRoot resolves the instance's delegated cgroup jobs subtree:
// the only region a holder's CgroupPath may live in for the sweep to reason
// about its population. Package variable so the admission tests can inject a
// plain stand-in root without a real delegated cgroup.
var delegatedJobsRoot = func() (string, error) {
	b, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(b), "\n") {
		if rest, ok := strings.CutPrefix(line, "0::"); ok {
			path := filepath.Join("/sys/fs/cgroup", strings.TrimSpace(rest))
			// The control plane enrolls in control/; job groups are siblings
			// under the delegated unit root, never children of control/.
			if filepath.Base(path) == "control" {
				path = filepath.Dir(path)
			}
			return filepath.Join(path, "jobs"), nil
		}
	}
	return "", fmt.Errorf("no unified-hierarchy entry in /proc/self/cgroup")
}

// canSweepDeadRunningHolder decides whether a dead supervisor's running
// holder may be swept (design section 4.4-2 recovery rules). The verdict is
// (true, "") when the row is removable, and (false, reason) when the
// admission must refuse: a running worker's life is only ever confirmed by
// the kernel, never guessed.
//
//   - A previous boot's workers are all dead by definition (the kernel kills
//     every process at reboot): sweep.
//   - Same boot, the row carries no cgroup path, or the path lies outside
//     this instance's delegated jobs subtree: unverifiable, refuse.
//   - Same boot, a legitimate path whose subtree holds no processes (the
//     row's worker already exited): sweep, and remove the emptied group so
//     the next job starts from a clean directory.
//   - Same boot, processes still inside, or a read error: refuse - the
//     worker may still live.
func (m *Manager) canSweepDeadRunningHolder(h wslock.Holder) (sweepable bool, reason string) {
	curBoot := readBootID()
	if curBoot != "" && h.BootID != "" && h.BootID != curBoot {
		return true, ""
	}
	if h.CgroupPath == "" {
		return false, "the row records no cgroup path; the worker population cannot be verified"
	}
	jobsRoot, err := delegatedJobsRoot()
	if err != nil {
		return false, fmt.Sprintf("the delegated cgroup root is unavailable: %v", err)
	}
	clean := filepath.Clean(h.CgroupPath)
	// Exactly inside the delegated jobs subtree: jobsRoot itself, anything
	// above it, or a path under a sibling instance must never pass (a
	// corrupt or forged row must not authorize verdicts about foreign
	// directories, however empty they are).
	if !strings.HasPrefix(clean, jobsRoot+string(os.PathSeparator)) {
		return false, fmt.Sprintf("cgroup path %s is outside this instance's delegated jobs subtree %s", clean, jobsRoot)
	}
	empty, err := managerCgroupSubtreeEmpty(clean)
	if err != nil {
		return false, fmt.Sprintf("the population check on %s failed: %v", clean, err)
	}
	if !empty {
		return false, fmt.Sprintf("cgroup %s still holds processes", clean)
	}
	// Empty, and safe to hand back. The procs file is unlinked first: on a
	// real cgroup the kernel owns that file and refuses the unlink
	// harmlessly, while the rmdir then removes the emptied group; on a plain
	// test stand-in both unlinks work. A removal failure is logged and
	// ignored: an empty group is inert, and the next job's MkdirAll recreates
	// the directory.
	_ = os.Remove(filepath.Join(clean, "cgroup.procs"))
	if err := os.Remove(clean); err != nil && !os.IsNotExist(err) {
		log.Printf("workspace sweep: job %s: removing emptied cgroup %s failed: %v", h.JobID, clean, err)
	}
	return true, ""
}

// managerCgroupSubtreeEmpty walks root and reports whether every cgroup in
// the subtree holds no processes. cgroup.procs is the authoritative signal
// because the v2 interface has no populated field on every host (MEASURED,
// W0-8). A missing root is empty (the group was never created or is already
// gone).
func managerCgroupSubtreeEmpty(root string) (bool, error) {
	if _, err := os.Stat(root); err != nil {
		if os.IsNotExist(err) {
			return true, nil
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
