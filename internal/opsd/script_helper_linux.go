//go:build linux

package opsd

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

func applyScriptDomain() error {
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return err
	}
	raw, err := os.ReadFile("/proc/sys/kernel/cap_last_cap")
	if err != nil {
		return err
	}
	last, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || last < 0 || last >= 256 {
		return fmt.Errorf("invalid cap_last_cap")
	}
	for cap := 0; cap <= last; cap++ {
		if err := unix.Prctl(unix.PR_CAPBSET_DROP, uintptr(cap), 0, 0, 0); err != nil && err != syscall.EPERM {
			return err
		}
	}
	if err := applyConfiguredCredentials(); err != nil {
		return err
	}
	hdr := &unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	data := []unix.CapUserData{{}, {}}
	if err := unix.Capset(hdr, &data[0]); err != nil {
		return err
	}
	if err := unix.Prctl(unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0); err != nil {
		return err
	}
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	noNewPrivs := false
	for _, line := range strings.Split(string(status), "\n") {
		if strings.HasPrefix(line, "NoNewPrivs:") {
			parts := strings.Fields(line)
			if len(parts) != 2 || parts[1] != "1" {
				return fmt.Errorf("NoNewPrivs proof failed")
			}
			noNewPrivs = true
		}
		// The inheritable, permitted, effective and ambient sets must be
		// empty. The bounding set is asserted readable but NOT zero: a
		// plain-user daemon cannot drop it (PR_CAPBSET_DROP needs
		// CAP_SETPCAP, MEASURED 2026-12-10), and with NoNewPrivs proven above
		// a leftover bounding bit is unusable - exec grants capabilities only
		// from a file's own sets, and a file without capabilities grants
		// nothing regardless of the bounding set.
		for _, name := range []string{"CapInh:", "CapPrm:", "CapEff:", "CapAmb:"} {
			if strings.HasPrefix(line, name) {
				parts := strings.Fields(line)
				if len(parts) != 2 || strings.TrimLeft(parts[1], "0") != "" {
					return syscall.EPERM
				}
				seen[name] = true
			}
		}
		if strings.HasPrefix(line, "CapBnd:") {
			seen["CapBnd:"] = true
		}
	}
	if len(seen) != 5 || !noNewPrivs {
		return fmt.Errorf("execution-domain status proof is incomplete")
	}
	return nil
}

func applyConfiguredCredentials() error {
	uid, err := strconv.ParseUint(os.Getenv("AGY_OPSD_SCRIPT_UID"), 10, 32)
	if err != nil || uid == 0 {
		return fmt.Errorf("invalid script UID proof")
	}
	gid, err := strconv.ParseUint(os.Getenv("AGY_OPSD_SCRIPT_GID"), 10, 32)
	if err != nil || gid == 0 {
		return fmt.Errorf("invalid script GID proof")
	}
	groupText := os.Getenv("AGY_OPSD_SCRIPT_GROUPS")
	groups := []int{}
	if groupText != "" {
		for _, rawGroup := range strings.Split(groupText, ",") {
			value, parseErr := strconv.ParseUint(rawGroup, 10, 31)
			if parseErr != nil || value == 0 {
				return fmt.Errorf("invalid supplementary group proof")
			}
			groups = append(groups, int(value))
		}
	}
	currentGroups, err := os.Getgroups()
	if err != nil {
		return err
	}
	if len(groups) != len(currentGroups) {
		if err := unix.Setgroups(groups); err != nil {
			return err
		}
	} else {
		for i := range groups {
			if groups[i] != currentGroups[i] {
				if err := unix.Setgroups(groups); err != nil {
					return err
				}
				break
			}
		}
	}
	if uint64(os.Getgid()) != gid {
		if err := unix.Setgid(int(gid)); err != nil {
			return err
		}
	}
	if uint64(os.Getuid()) != uid {
		if err := unix.Setuid(int(uid)); err != nil {
			return err
		}
	}
	return nil
}

func execScriptTarget(path string, argv []string) error {
	pid, err := syscall.ForkExec(path, argv, &syscall.ProcAttr{
		Dir:   "/",
		Env:   []string{"PATH=/usr/bin:/bin", "HOME=/", "LANG=C", "LC_ALL=C"},
		Files: []uintptr{0, 1, 2},
		// The helper already owns the new session and process group. Keeping the
		// target in that group lets the parent kill the complete direct tree.
		Sys: &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL},
	})
	if err != nil {
		return err
	}
	var status syscall.WaitStatus
	if _, err := syscall.Wait4(pid, &status, 0, nil); err != nil {
		return err
	}
	if status.Exited() {
		if status.ExitStatus() == 0 {
			return nil
		}
		return &ScriptExitError{Code: status.ExitStatus()}
	}
	if status.Signaled() {
		return &ScriptExitError{Code: 128 + int(status.Signal())}
	}
	return fmt.Errorf("script target ended without an exit status")
}
