//go:build linux && amd64

// Package sysaudit provides a small fail-closed ptrace auditor for the trusted
// control-plane command boundary. It records every execve/execveat/connect
// syscall made by the command and its descendants. It is intentionally not a
// sandbox: the caller must still enforce argv, credentials and network policy.
package sysaudit

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"sync"
	"syscall"
)

// Event is one observed syscall. Path/Argv are populated for exec events and
// Address for connect events. Result is the syscall return value.
type Event struct {
	PID     int      `json:"pid"`
	Syscall string   `json:"syscall"`
	Path    string   `json:"path,omitempty"`
	Argv    []string `json:"argv,omitempty"`
	Address string   `json:"address,omitempty"`
	Result  int64    `json:"result"`
}

type recorder struct {
	mu     sync.Mutex
	file   *os.File
	encode *json.Encoder
}

func newRecorder(path string) (*recorder, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return nil, err
	}
	return &recorder{file: f, encode: json.NewEncoder(f)}, nil
}

func (r *recorder) add(event Event) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.encode.Encode(event)
}

func (r *recorder) close() error {
	if err := r.file.Sync(); err != nil {
		_ = r.file.Close()
		return err
	}
	return r.file.Close()
}

// Run executes argv under ptrace and appends JSON-lines audit events to logPath.
// Stdio is inherited so the auditor adds no pipe or buffering layer.
func Run(ctx context.Context, logPath string, argv []string) (code int, retErr error) {
	if len(argv) == 0 || argv[0] == "" {
		return 1, errors.New("empty command")
	}
	rec, err := newRecorder(logPath)
	if err != nil {
		return 1, err
	}
	defer func() {
		if err := rec.close(); retErr == nil && err != nil {
			code, retErr = 1, fmt.Errorf("close audit log: %w", err)
		}
	}()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Ptrace: true, Setsid: true}
	if err := cmd.Start(); err != nil {
		return 1, err
	}
	pid := cmd.Process.Pid
	defer cmd.Process.Release()
	// PtraceTraceme stops the child before exec. Consume that stop explicitly
	// before installing options; relying on cmd.Start to leave it stopped races
	// with very short commands on some kernels.
	var initial syscall.WaitStatus
	if _, err := syscall.Wait4(pid, &initial, 0, nil); err != nil {
		return 1, fmt.Errorf("ptrace initial wait: %w", err)
	}
	if initial.Exited() {
		return initial.ExitStatus(), nil
	}
	if !initial.Stopped() {
		return 1, fmt.Errorf("ptrace child did not stop before exec")
	}
	const (
		ptraceOTraceSysGood = 0x00000001
		ptraceOTraceFork    = 0x00000002
		ptraceOTraceVFork   = 0x00000004
		ptraceOTraceClone   = 0x00000008
		ptraceOTraceExec    = 0x00000010
		ptraceOExitKill     = 0x00100000
	)
	const options = ptraceOTraceSysGood | ptraceOTraceClone |
		ptraceOTraceFork | ptraceOTraceVFork |
		ptraceOTraceExec | ptraceOExitKill
	entry := map[int]bool{}
	if initial.StopSignal() == syscall.SIGTRAP {
		// The kernel's post-exec trap no longer exposes the original execve
		// arguments reliably. The command line is known at this boundary, so
		// record it directly and pair it with the following syscall-exit stop.
		if err := rec.add(Event{PID: pid, Syscall: "execve", Path: argv[0], Argv: append([]string(nil), argv...)}); err != nil {
			return 1, err
		}
		entry[pid] = false
	}
	if err := syscall.PtraceSetOptions(pid, options); err != nil {
		_ = cmd.Process.Kill()
		return 1, fmt.Errorf("ptrace options: %w", err)
	}
	if err := syscall.PtraceSyscall(pid, 0); err != nil {
		return 1, fmt.Errorf("ptrace resume: %w", err)
	}
	exitCode := 1
	for {
		var status syscall.WaitStatus
		child, err := syscall.Wait4(-1, &status, 0x40000000, nil) // __WALL
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if errors.Is(err, syscall.ECHILD) {
			break
		}
		if err != nil {
			return 1, fmt.Errorf("wait4: %w", err)
		}
		if status.Exited() {
			if child == pid {
				exitCode = status.ExitStatus()
			}
			continue
		}
		if status.Signaled() {
			if child == pid {
				exitCode = 128 + int(status.Signal())
			}
			continue
		}
		if !status.Stopped() {
			continue
		}
		sig := status.StopSignal()
		switch {
		case sig == syscall.SIGTRAP|0x80:
			var regs syscall.PtraceRegs
			if err := syscall.PtraceGetRegs(child, &regs); err != nil {
				return 1, fmt.Errorf("ptrace regs: %w", err)
			}
			if entry[child] {
				entry[child] = false
				if event, ok := exitEvent(child, regs); ok {
					if err := rec.add(event); err != nil {
						return 1, err
					}
				}
			} else {
				entry[child] = true
				if event, ok := entryEvent(child, regs); ok {
					if err := rec.add(event); err != nil {
						return 1, err
					}
				}
			}
			if err := syscall.PtraceSyscall(child, 0); err != nil && !errors.Is(err, syscall.ESRCH) {
				return 1, err
			}
		case sig == syscall.SIGTRAP:
			event, err := syscall.PtraceGetEventMsg(child)
			if err == nil && event != 0 {
				// Clone/fork/vfork children inherit tracing and are reaped by
				// the Wait4 loop above. No separate registration is needed.
				_ = event
			}
			if err := syscall.PtraceSyscall(child, 0); err != nil && !errors.Is(err, syscall.ESRCH) {
				return 1, err
			}
		default:
			if err := syscall.PtraceSyscall(child, int(sig)); err != nil && !errors.Is(err, syscall.ESRCH) {
				return 1, err
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return exitCode, err
	}
	return exitCode, nil
}

func entryEvent(pid int, regs syscall.PtraceRegs) (Event, bool) {
	switch regs.Orig_rax {
	case 59: // execve
		path := cString(pid, uint64(regs.Rdi))
		if path == "" {
			path = "<unreadable>"
		}
		argv := argvStrings(pid, uint64(regs.Rsi))
		return Event{PID: pid, Syscall: "execve", Path: path, Argv: argv}, true
	case 322: // execveat
		path := cString(pid, uint64(regs.Rsi))
		if path == "" {
			path = fmt.Sprintf("<execveat dirfd=%d>", regs.Rdi)
		}
		argv := argvStrings(pid, uint64(regs.Rdx))
		return Event{PID: pid, Syscall: "execveat", Path: path, Argv: argv}, true
	case 42: // connect
		address := socketAddress(pid, uint64(regs.Rsi), int(regs.Rdx))
		return Event{PID: pid, Syscall: "connect", Address: address}, true
	default:
		return Event{}, false
	}
}

func exitEvent(pid int, regs syscall.PtraceRegs) (Event, bool) {
	// The event emitted at syscall exit carries the kernel return value. Keep
	// the same syscall name so consumers can pair entries without guessing.
	switch regs.Orig_rax {
	case 59:
		return Event{PID: pid, Syscall: "execve", Result: int64(regs.Rax)}, true
	case 322:
		return Event{PID: pid, Syscall: "execveat", Result: int64(regs.Rax)}, true
	case 42:
		return Event{PID: pid, Syscall: "connect", Result: int64(regs.Rax)}, true
	default:
		return Event{}, false
	}
}

func cString(pid int, addr uint64) string {
	if addr == 0 {
		return ""
	}
	buf := make([]byte, 128)
	n, err := syscall.PtracePeekData(pid, uintptr(addr), buf)
	if err != nil && n == 0 {
		return ""
	}
	for i, b := range buf[:n] {
		if b == 0 {
			return string(buf[:i])
		}
	}
	return string(buf[:n])
}

func argvStrings(pid int, addr uint64) []string {
	if addr == 0 {
		return nil
	}
	var out []string
	for i := 0; i < 64; i++ {
		buf := make([]byte, 8)
		if n, err := syscall.PtracePeekData(pid, uintptr(addr+uint64(i*8)), buf); err != nil || n < 8 {
			break
		}
		ptr := binary.LittleEndian.Uint64(buf)
		if ptr == 0 {
			break
		}
		out = append(out, cString(pid, ptr))
	}
	return out
}

func socketAddress(pid int, addr uint64, length int) string {
	if addr == 0 || length <= 0 {
		return "<invalid>"
	}
	size := length
	if size > 128 {
		size = 128
	}
	buf := make([]byte, size)
	n, err := syscall.PtracePeekData(pid, uintptr(addr), buf)
	if err != nil || n < 2 {
		return "<unreadable>"
	}
	buf = buf[:n]
	family := binary.LittleEndian.Uint16(buf[:2])
	switch family {
	case syscall.AF_INET:
		if len(buf) < 16 {
			return "<short-inet>"
		}
		ip := net.IP(buf[4:8])
		return net.JoinHostPort(ip.String(), fmt.Sprint(binary.BigEndian.Uint16(buf[2:4])))
	case syscall.AF_INET6:
		if len(buf) < 24 {
			return "<short-inet6>"
		}
		ip := net.IP(buf[8:24])
		return net.JoinHostPort(ip.String(), fmt.Sprint(binary.BigEndian.Uint16(buf[2:4])))
	case syscall.AF_UNIX:
		if len(buf) == 2 {
			return "unix:<unnamed>"
		}
		if buf[1] == 0 {
			return "unix:@" + string(buf[2:])
		}
		for i := 1; i < len(buf); i++ {
			if buf[i] == 0 {
				return "unix:" + string(buf[1:i])
			}
		}
		return "unix:" + string(buf[1:])
	default:
		return fmt.Sprintf("family=%d", family)
	}
}
