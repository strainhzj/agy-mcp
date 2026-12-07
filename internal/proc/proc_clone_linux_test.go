//go:build linux

package proc

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestSpawnPlainForkExec runs everywhere: the raw clone3+exec shape with no
// cgroup binding must exec, pass the child's stdio, and reap to the child's
// exit code. Removing the child-side dup/exec raw syscalls turns this red
// (the child never produces output).
func TestSpawnPlainForkExec(t *testing.T) {
	out := filepath.Join(t.TempDir(), "out")
	f, err := os.OpenFile(out, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(t.TempDir(), "echo.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho spawned-$1 > \""+out+"\"\nexit 7\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	stdin, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer stdin.Close()
	pid, err := SpawnIntoCgroup(0, script, []string{script, "marker"}, nil, SpawnOptions{Dir: "", NewPgroup: true, Stdin: stdin, Stdout: f, Stderr: f})
	if err != nil {
		t.Fatalf("spawn: %v", err)
	}
	code, err := WaitPid(pid)
	if err != nil {
		t.Fatalf("wait: %v", err)
	}
	if code != 7 {
		t.Fatalf("child exit = %d, want 7", code)
	}
	b, err := os.ReadFile(out)
	if err != nil || strings.TrimSpace(string(b)) != "spawned-marker" {
		t.Fatalf("child output = %q (%v); the exec or the stdio dup broke", b, err)
	}
}

// TestSpawnIntoCgroupRunsInGroup exercises the atomic binding end to end,
// but only where a writable cgroup subtree is provided (the sandbox's
// cgroupfs is read-only; the W0 trial host provides AGY_PROC_TEST_CGROUP).
// The child's first self-observation must name the target group, and the
// group must be empty again after the reap (the population check the
// admission sweep builds on).
func TestSpawnIntoCgroupRunsInGroup(t *testing.T) {
	cg := os.Getenv("AGY_PROC_TEST_CGROUP")
	if cg == "" {
		t.Skip("AGY_PROC_TEST_CGROUP not set; atomic cgroup binding needs a writable subtree")
	}
	grp := filepath.Join(cg, "proc-test")
	if err := os.Mkdir(grp, 0o755); err != nil {
		t.Fatalf("mkdir probe group: %v", err)
	}
	defer os.Remove(grp)
	f, err := os.Open(grp)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	obs := filepath.Join(t.TempDir(), "obs")
	script := filepath.Join(t.TempDir(), "cg.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\ncat /proc/self/cgroup > \""+obs+"\"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	pid, err := SpawnIntoCgroup(f.Fd(), script, []string{script}, nil, SpawnOptions{})
	if err != nil {
		t.Fatalf("cgroup spawn: %v", err)
	}
	if _, err := WaitPid(pid); err != nil {
		t.Fatalf("wait: %v", err)
	}
	b, err := os.ReadFile(obs)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), filepath.Base(cg)) {
		t.Fatalf("child's first cgroup observation = %q, want the probe group %q", b, filepath.Base(cg))
	}
	procs, err := os.ReadFile(filepath.Join(grp, "cgroup.procs"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(procs)) != "" {
		t.Fatalf("group not empty after reap: %q", procs)
	}
	_ = exec.Command("true")
}

func TestSpawnPlainForkPassesEnvironment(t *testing.T) {
	out := filepath.Join(t.TempDir(), "env")
	script := filepath.Join(t.TempDir(), "env.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nprintf '%s' \"$W0_SPAWN_ENV\" > \""+out+"\"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	pid, err := SpawnIntoCgroup(0, script, []string{script}, []string{"W0_SPAWN_ENV=passed"}, SpawnOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := WaitPid(pid); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(out)
	if err != nil || string(b) != "passed" {
		t.Fatalf("child environment = %q (%v)", b, err)
	}
}
