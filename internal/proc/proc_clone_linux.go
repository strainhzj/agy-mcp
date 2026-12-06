//go:build linux

package proc

import (
	"fmt"
	"os"
	"runtime"
	"syscall"
	"unsafe"
)

// The clone3-based atomic cgroup spawn (design plans/write-capability-design.md
// section 4.4-2): the child is born inside the job's cgroup, so there is no
// window in which a worker runs outside the group it will be accounted and
// reaped in. The mechanics were measured on this host before implementation
// (W0-8): clone3 accepts the 88-byte clone_args (cgroup at offset 80) and
// rejects larger sizes with E2BIG, and a clone target outside the caller's
// own cgroup subtree fails with EACCES for an unprivileged caller - which is
// why the spawn happens inside the unit's delegated subtree.

const (
	sysClone3       = 435
	sysExecve       = 59
	sysExit         = 60
	sysChdir        = 80
	cloneIntoCgroup = 0x200000000
	sigChild        = 17 // SIGCHLD: clone3's mandatory exit_signal shape
)

// cloneArgs mirrors the kernel's struct clone_args (linux/sched.h): eleven
// 64-bit fields through cgroup, then one reserved field this build keeps
// zero. The size passed to clone3 is exactly 88 bytes - the kernel refuses
// anything larger with E2BIG (measured, kernel 6.12).
type cloneArgs struct {
	flags      uint64
	pidfd      uint64
	childTid   uint64
	parentTid  uint64
	exitSignal uint64
	stack      uint64
	stackSize  uint64
	tls        uint64
	setTid     uint64
	setTidSize uint64
	cgroup     uint64
	reserved   uint64
}

// CgroupSpawnUnsupported reports that the clone3 primitive is unavailable on
// this platform; a writable admission refuses rather than spawning with a
// migration window.
var CgroupSpawnUnsupported = syscall.ENOSYS

// SpawnIntoCgroup forks the caller with clone3(CLONE_INTO_CGROUP) and execs
// argv0 in the child, which is born directly inside the cgroup named by
// cgDirFD. stdin/stdout/stderr are dup'd over the child's 0/1/2 before the
// exec; dir is chdir'd when non-empty. It returns the child's pid; the
// caller reaps it (syscall.Wait4) - os/exec cannot be mixed with this spawn,
// because os/exec waits through its own reaper.
//
// The child is single-threaded and shares nothing with the caller's Go
// runtime: between clone3 and execve the only safe actions are raw syscalls,
// so every pointer the child touches (argv0, argv, env, dir) is marshaled to
// NUL-terminated bytes before the fork, and the child body is raw syscalls
// only. This is the same shape the W0-8 probes measured end to end.
func SpawnIntoCgroup(cgDirFD uintptr, argv0 string, argv []string, env []string, dir string, newPgroup bool, stdin, stdout, stderr *os.File) (int, error) {
	if len(argv) == 0 {
		return -1, fmt.Errorf("empty argv")
	}
	// Marshal everything the child needs before the fork: heap objects in
	// existence at clone3 are valid in the child's copy of the address space,
	// and no Go allocation happens after it on the child side.
	argv0b, err := syscall.ByteSliceFromString(argv0)
	if err != nil {
		return -1, fmt.Errorf("argv0: %w", err)
	}
	argv0p := &argv0b[0]
	argvp, err := marshalStringVector(argv)
	if err != nil {
		return -1, fmt.Errorf("argv: %w", err)
	}
	envp, err := marshalStringVector(env)
	if err != nil {
		return -1, fmt.Errorf("env: %w", err)
	}
	var dirp *byte
	if dir != "" {
		dirb, derr := syscall.ByteSliceFromString(dir)
		if derr != nil {
			return -1, fmt.Errorf("dir: %w", derr)
		}
		dirp = &dirb[0]
	}
	// The stdio dup plan: (from, to) pairs resolved before the fork, so the
	// child only runs dup2-class raw syscalls. A nil file leaves the child's
	// descriptor as-is (the parent's 0/1/2 pass through the fork).
	type dupPlan struct{ from, to uint64 }
	var dups []dupPlan
	mapStd := func(f *os.File, to uint64) {
		if f != nil {
			dups = append(dups, dupPlan{from: uint64(f.Fd()), to: to})
		}
	}
	mapStd(stdin, 0)
	mapStd(stdout, 1)
	mapStd(stderr, 2)

	// Lock the thread: clone3 must not run on a thread the runtime moves
	// between, and the child inherits only this thread.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	args := cloneArgs{exitSignal: sigChild}
	if cgDirFD != 0 {
		// A zero fd means a plain fork (no cgroup binding): the primitive
		// stays testable on hosts without a writable cgroup, and callers
		// never pass 0 for the real spawn.
		args.flags = cloneIntoCgroup
		args.cgroup = uint64(cgDirFD)
	}
	pid, _, errno := syscall.Syscall(sysClone3, uintptr(unsafe.Pointer(&args)), 88, 0)
	if errno != 0 {
		return -1, fmt.Errorf("clone3: %w", errno)
	}
	if pid == 0 {
		// Child: single-threaded fork of the caller. Raw syscalls only; exec
		// or exit, nothing else. dup2 (not dup3) keeps the widest kernel
		// compatibility here; the stdio descriptors the exec leaves behind
		// are the dup targets, and every source descriptor carries
		// close-on-exec, so the exec itself reaps the originals.
		for _, d := range dups {
			if d.from != d.to {
				syscall.RawSyscall(syscall.SYS_DUP2, uintptr(d.from), uintptr(d.to), 0)
			}
		}
		if newPgroup {
			// Own process group: the supervisor's cancel/timeout escalation
			// kills -pgid, which must not reach the supervisor itself.
			syscall.RawSyscall(syscall.SYS_SETPGID, 0, 0, 0)
		}
		if dirp != nil {
			syscall.RawSyscall(sysChdir, uintptr(unsafe.Pointer(dirp)), 0, 0)
		}
		syscall.RawSyscall(sysExecve, uintptr(unsafe.Pointer(argv0p)),
			uintptr(unsafe.Pointer(&argvp[0])), uintptr(unsafe.Pointer(&envp[0])))
		// execve failed; nothing else is safe. 127 follows the
		// command-not-runnable convention the job store's sentinels use.
		syscall.RawSyscall(sysExit, 127, 0, 0)
		return -1, syscall.EPERM // unreachable
	}
	return int(int32(pid)), nil
}

// WaitPid reaps one direct child, returning its exit code in the shell
// convention (128+signal for a signal death), so the job store's sentinel
// handling keeps one encoding for every spawner.
func WaitPid(pid int) (int, error) {
	var ws syscall.WaitStatus
	_, err := syscall.Wait4(pid, &ws, 0, nil)
	if err != nil {
		return -1, err
	}
	if ws.Exited() {
		return ws.ExitStatus(), nil
	}
	if ws.Signaled() {
		return 128 + int(ws.Signal()), nil
	}
	return -1, fmt.Errorf("child %d stopped without exiting", pid)
}

// marshalStringVector builds a NUL-terminated pointer array for execve:
// every string becomes a NUL-terminated byte slice, and the array ends with
// a nil pointer.
func marshalStringVector(ss []string) ([]*byte, error) {
	out := make([]*byte, 0, len(ss)+1)
	for _, s := range ss {
		p, err := syscall.ByteSliceFromString(s)
		if err != nil {
			return nil, err
		}
		out = append(out, &p[0])
	}
	return append(out, nil), nil
}
