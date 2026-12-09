//go:build linux

package supervisor

import (
	"bytes"
	"errors"
	"log"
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

// cgroupForJob creates and opens the delegated job group for one job id: the
// directory the clone3 spawn binds the worker into (CLONE_INTO_CGROUP takes
// an open fd on the cgroup directory). Before creating it, leftover empty
// groups from earlier jobs are swept (best effort): the post-run sweep races
// the asynchronous PID-namespace teardown and may have left an emptied group
// behind, and nothing else would ever remove it. It returns the open directory, the
// group's absolute path (the holder registry's CgroupPath and the post-run
// cleanup target), or an error - and a caller that gets one refuses the job
// (ExitSpawnFail) rather than spawning outside the group.
//
// It is a package variable only so tests without a delegated cgroup can
// inject a stand-in: a nil file (the supervisor then spawns through the
// plain-fork fd 0 form of SpawnIntoCgroup) plus a plain directory that
// stands in for the group path. Production keeps this resolver, and nothing
// falls back to a non-cgroup spawn when it fails.
var cgroupForJob = func(jobID string) (*os.File, string, error) {
	cgDir, err := selfCgroupPath()
	if err != nil {
		return nil, "", err
	}
	jobsDir := filepath.Join(cgDir, "jobs")
	for _, dir := range staleJobGroups(jobsDir) {
		sweepJobCgroup(dir)
	}
	jobCG := filepath.Join(jobsDir, "job-"+jobID)
	if err := os.MkdirAll(jobCG, 0o700); err != nil {
		return nil, "", err
	}
	f, err := os.Open(jobCG)
	if err != nil {
		return nil, "", err
	}
	return f, jobCG, nil
}

// staleJobGroups lists the leftover job group directories under the
// delegated jobs subtree (empty when the subtree cannot be read).
func staleJobGroups(jobsDir string) []string {
	entries, err := os.ReadDir(jobsDir)
	if err != nil {
		return nil
	}
	var out []string
	for _, entry := range entries {
		if entry.IsDir() && strings.HasPrefix(entry.Name(), "job-") {
			out = append(out, filepath.Join(jobsDir, entry.Name()))
		}
	}
	return out
}

// sweepJobCgroup removes the job's delegated group once it holds no
// processes (best effort: a group that still reports processes, or a removal
// that fails, is left for the admission sweep and only logged). The procs
// file is unlinked first - on a real cgroup the kernel owns that file and
// refuses the unlink harmlessly, while the rmdir then removes the emptied
// group; on a plain test stand-in both unlinks work. A missing group is
// already gone: nothing to do.
func sweepJobCgroup(jobCG string) {
	if jobCG == "" {
		return
	}
	b, err := os.ReadFile(filepath.Join(jobCG, "cgroup.procs"))
	if err != nil && !os.IsNotExist(err) {
		log.Printf("job cgroup %s: read cgroup.procs: %v; leaving the group for the admission sweep", jobCG, err)
		return
	}
	if len(bytes.TrimSpace(b)) != 0 {
		log.Printf("job cgroup %s still holds processes; leaving the group for the admission sweep", jobCG)
		return
	}
	_ = os.Remove(filepath.Join(jobCG, "cgroup.procs"))
	if err := os.Remove(jobCG); err != nil && !os.IsNotExist(err) {
		log.Printf("job cgroup %s removal failed: %v", jobCG, err)
	}
}
