//go:build !linux

package proc

import (
	"os"
	"syscall"
)

// SpawnIntoCgroup is Linux-only: clone3 with CLONE_INTO_CGROUP has no
// portable form, and the writable pipeline refuses admissions rather than
// spawning with a migration window. See proc_clone_linux.go.
var CgroupSpawnUnsupported = syscall.ENOSYS

func SpawnIntoCgroup(cgDirFD uintptr, argv0 string, argv []string, env []string, dir string, newPgroup bool, stdin, stdout, stderr *os.File) (int, error) {
	return -1, CgroupSpawnUnsupported
}

// WaitPid is the non-Linux stub of the raw-spawn reaper.
func WaitPid(pid int) (int, error) { return -1, CgroupSpawnUnsupported }
