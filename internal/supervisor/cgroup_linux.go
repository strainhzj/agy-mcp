//go:build linux

package supervisor

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// selfCgroupPath resolves this process's place in the unified v2 hierarchy to
// an absolute /sys/fs/cgroup path: the delegated-subtree root the supervisor
// creates its job groups under (Delegate=yes makes the subtree writable by
// the unit user).
func selfCgroupPath() (string, error) {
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
			return path, nil
		}
	}
	return "", errors.New("no unified-hierarchy entry in /proc/self/cgroup")
}

// jobCgroupPath is the delegated job group for one job id.
func jobCgroupPath(jobID string) string {
	cg, err := selfCgroupPath()
	if err != nil {
		return ""
	}
	return filepath.Join(cg, "jobs", "job-"+jobID)
}
