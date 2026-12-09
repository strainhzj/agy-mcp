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
// this platform. On Linux the primitive is supported (MEASURED, W0-8), so the
// value is nil and the supervisor's writable spawn takes the atomic
// clone3(CLONE_INTO_CGROUP) path; its setup failures (a missing or unwritable
// delegated cgroup) surface as ExitSpawnFail, never as a fallback to a
// migration-shaped spawn. The non-Linux stub keeps syscall.ENOSYS so a
// writable admission refuses there rather than spawning with a migration
// window.
var CgroupSpawnUnsupported error = nil

// SpawnOptions carries the child-shaping flags of SpawnIntoCgroup.
type SpawnOptions struct {
	// Dir is the child's working directory; empty keeps the caller's.
	Dir string
	// NewPgroup makes the child its own process group (setpgid(0,0)), so a
	// supervisor's -pgid escalation reaches only the worker tree.
	NewPgroup bool
	// Setsid makes the child a session leader without a controlling terminal
	// (setsid(2)). It implies a fresh process group; agy opens /dev/tty and
	// would otherwise be stopped by SIGTTOU under a real terminal.
	Setsid bool
	// Stdin/Stdout/Stderr are dup'd over the child's 0/1/2. nil leaves the
	// inherited descriptor.
	Stdin  *os.File
	Stdout *os.File
	Stderr *os.File
	// ExtraDups dup additional descriptors to fixed numbers before the exec
	// (fd 3 for the fd3 handshake: bubblewrap passes extra descriptors
	// through unchanged, MEASURED W0-7). dup2 clears close-on-exec on the
	// target, so the exec keeps it.
	ExtraDups []Dup
}

// Dup is one child-side descriptor move: from (the parent-side fd the child
// inherited) to (the number the execed program sees).
type Dup struct {
	From *os.File
	To   uint64
}

// SpawnIntoCgroup forks the caller with clone3(CLONE_INTO_CGROUP) and execs
// argv0 in the child, which is born directly inside the cgroup named by
// cgDirFD. It returns the child's pid; the caller reaps it (syscall.Wait4) -
// os/exec cannot be mixed with this spawn, because os/exec waits through its
// own reaper.
//
// The child is single-threaded and shares nothing with the caller's Go
// runtime: between clone3 and execve the only safe actions are raw syscalls,
// so every pointer the child touches (argv0, argv, env, dir) is marshaled to
// NUL-terminated bytes before the fork, and the child body is raw syscalls
// only. This is the same shape the W0-8 probes measured end to end.
func SpawnIntoCgroup(cgDirFD uintptr, argv0 string, argv []string, env []string, opts SpawnOptions) (int, error) {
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
	if opts.Dir != "" {
		dirb, derr := syscall.ByteSliceFromString(opts.Dir)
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
	mapStd(opts.Stdin, 0)
	mapStd(opts.Stdout, 1)
	mapStd(opts.Stderr, 2)
	for _, d := range opts.ExtraDups {
		if d.From != nil {
			dups = append(dups, dupPlan{from: uint64(d.From.Fd()), to: d.To})
		}
	}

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
		// close-on-exec, so a moved descriptor's original is reaped by the
		// exec itself.
		for _, d := range dups {
			if d.from != d.to {
				syscall.RawSyscall(syscall.SYS_DUP2, uintptr(d.from), uintptr(d.to), 0)
			} else {
				// A self-dup (the fd 3 handshake exactly when the pipe lands
				// on descriptor 3) cannot move anything: dup2 is a no-op that
				// leaves close-on-exec set, and the exec would close the very
				// descriptor the child is meant to receive. Clear the flag
				// with fcntl so the exec keeps fd 3.
				syscall.RawSyscall(syscall.SYS_FCNTL, uintptr(d.to), syscall.F_SETFD, 0)
			}
		}
		switch {
		case opts.Setsid:
			// Own session, no controlling terminal, fresh process group
			// (setsid(2) fails only for a group leader, and a clone3 child is
			// not one: its pgid is still the caller's).
			syscall.RawSyscall(syscall.SYS_SETSID, 0, 0, 0)
		case opts.NewPgroup:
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
