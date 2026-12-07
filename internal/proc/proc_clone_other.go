//go:build !linux

package proc

import (
	"os"
	"syscall"
)

// SpawnOptions carries the child-shaping flags of SpawnIntoCgroup. It exists
// on every platform so callers keep one shape; see proc_clone_linux.go for
// the field docs.
type SpawnOptions struct {
	Dir       string
	NewPgroup bool
	Setsid    bool
	Stdin     *os.File
	Stdout    *os.File
	Stderr    *os.File
	ExtraDups []Dup
}

// Dup is one child-side descriptor move.
type Dup struct {
	From *os.File
	To   uint64
}

// CgroupSpawnUnsupported reports that the clone3 primitive is unavailable on
// this platform; a writable admission refuses rather than spawning with a
// migration window.
var CgroupSpawnUnsupported error = syscall.ENOSYS

func SpawnIntoCgroup(cgDirFD uintptr, argv0 string, argv []string, env []string, opts SpawnOptions) (int, error) {
	return -1, CgroupSpawnUnsupported
}

// WaitPid is the non-Linux stub of the raw-spawn reaper.
func WaitPid(pid int) (int, error) { return -1, CgroupSpawnUnsupported }
