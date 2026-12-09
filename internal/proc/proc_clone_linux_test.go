//go:build linux

package proc

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestCgroupSpawnSupportedOnLinux pins the platform gate: the Linux build
// reports the clone3 primitive as available, so the supervisor's raw-spawn
// gate opens and writable jobs are born inside their delegated group.
// Reverting CgroupSpawnUnsupported to syscall.ENOSYS turns this red (that
// bug kept the whole isolation chain dead in production).
func TestCgroupSpawnSupportedOnLinux(t *testing.T) {
	if CgroupSpawnUnsupported != nil {
		t.Fatalf("CgroupSpawnUnsupported = %v on Linux; the raw-spawn gate stays closed", CgroupSpawnUnsupported)
	}
}

// pipeAtFD3 returns a pipe whose read end sits exactly on descriptor 3 -
// the boundary the handshake dup plan must survive. If the runtime keeps a
// permanent holder on descriptor 3, the test skips: pinning the from==to
// case is its whole point, and a different descriptor would silently test
// the wrong branch.
func pipeAtFD3(t *testing.T) (pr, pw *os.File) {
	t.Helper()
	for range 64 {
		a, b, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		if a.Fd() == 3 {
			return a, b
		}
		_ = a.Close()
		_ = b.Close()
	}
	t.Skip("no free descriptor 3 in this process; cannot pin the from==to dup boundary")
	return nil, nil
}

// TestSpawnExtraDupPassesFD3 pins the extra-descriptor plumbing of the raw
// spawn (the fd 3 handshake): a dup source that IS descriptor 3 must
// survive the exec - dup2 cannot clear its close-on-exec flag, so the fcntl
// branch is what keeps the handshake pipe alive (removing that branch turns
// this red) - and a moved source must arrive at its target number.
func TestSpawnExtraDupPassesFD3(t *testing.T) {
	tmp := t.TempDir()
	out3 := filepath.Join(tmp, "out3")
	out5 := filepath.Join(tmp, "out5")
	script := filepath.Join(tmp, "rd3.sh")
	body := "#!/bin/sh\ndd bs=1 count=1 <&3 > \"" + out3 + "\" 2>/dev/null\ndd bs=1 count=1 <&5 > \"" + out5 + "\" 2>/dev/null\n"
	if err := os.WriteFile(script, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}

	pr3, pw3 := pipeAtFD3(t)
	defer func() { _ = pr3.Close() }()
	defer func() { _ = pw3.Close() }()
	pr5, pw5, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pr5.Close() }()
	defer func() { _ = pw5.Close() }()
	// The tokens are in the pipes before the fork, so the child reads them
	// whenever it gets scheduled; no parent-side release ordering involved.
	if _, err := pw3.WriteString("G"); err != nil {
		t.Fatal(err)
	}
	if _, err := pw5.WriteString("G"); err != nil {
		t.Fatal(err)
	}
	pid, err := SpawnIntoCgroup(0, script, []string{script}, nil, SpawnOptions{
		ExtraDups: []Dup{{From: pr3, To: 3}, {From: pr5, To: 5}},
	})
	if err != nil {
		t.Fatalf("spawn: %v", err)
	}
	code, err := WaitPid(pid)
	if err != nil {
		t.Fatalf("wait: %v", err)
	}
	if code != 0 {
		t.Fatalf("child exit = %d, want 0 (a failed fd-3 read reports the dd failure)", code)
	}
	for _, tc := range []struct {
		name, path string
	}{
		{"fd 3 survives the exec when the source is fd 3", out3},
		{"fd 5 receives the moved source", out5},
	} {
		b, err := os.ReadFile(tc.path)
		if err != nil || string(b) != "G" {
			t.Fatalf("%s: out = %q (%v), want G", tc.name, b, err)
		}
	}
}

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
