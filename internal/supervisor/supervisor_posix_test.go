//go:build linux || darwin

package supervisor

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/tphakala/agy-mcp/v2/internal/jobstore"
	"github.com/tphakala/agy-mcp/v2/internal/streamjson"
	"github.com/tphakala/agy-mcp/v2/internal/testutil"
)

// These tests drive Run, which supervises on Linux and macOS (process groups,
// signal forwarding); the file is gated linux || darwin. The pure tests
// (resolveExitCode, effectiveTimeout) stay in supervisor_test.go so they run
// everywhere.

// TestSupervisorCancelFileWritesSIGTERMSentinel: a manager cancel writes the
// sentinel file, then SIGTERMs the supervisor; the arriving signal plus the
// present file must yield the ExitSIGTERM sentinel (cancelled), even though
// the same signal without the file means an external stop.
func TestSupervisorCancelFileWritesSIGTERMSentinel(t *testing.T) {
	dir := t.TempDir()
	agy := testutil.WriteFakeAgy(t, testutil.FakeAgy{Sleep: 2 * time.Second})
	writeMeta(t, dir, jobstore.Meta{
		ID: "j", AgyPath: agy, Args: []string{"-p", "x"},
		StartedAt: time.Now(), Timeout: time.Minute,
	})
	errCh := make(chan error, 1)
	go func() { errCh <- Run(dir) }()
	waitForCaptureFiles(t, dir)
	if err := jobstore.WriteCancelDir(dir); err != nil {
		t.Fatalf("write cancel sentinel: %v", err)
	}
	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatalf("self-SIGTERM: %v", err)
	}
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not complete after the file-gated cancel")
	}
	code, _ := os.ReadFile(jobstore.ExitCodePath(dir))
	if got := strings.TrimSpace(string(code)); got != strconv.Itoa(jobstore.ExitSIGTERM) {
		t.Fatalf("exit_code = %q, want %d (manager cancel)", got, jobstore.ExitSIGTERM)
	}
}

// TestSupervisorExternalTermLeavesSentinelAbsent is the S5 restart-recycle
// regression: a SIGTERM without the cancel sentinel file is an external
// termination (a systemd stop/restart), not a manager cancel. The supervisor
// must exit WITHOUT writing the exit-code sentinel so the manager's restore
// classifies the job as interrupted, never as a fabricated cancel (MEASURED
// 2026-12-03 on the live deployment: a restart during a running job reported
// "cancelled"; the plan's Phase 1 restart rule requires "interrupted"). This
// test goes red on the old file-blind signal handling.
func TestSupervisorExternalTermLeavesSentinelAbsent(t *testing.T) {
	dir := t.TempDir()
	agy := testutil.WriteFakeAgy(t, testutil.FakeAgy{Sleep: 800 * time.Millisecond})
	writeMeta(t, dir, jobstore.Meta{
		ID: "j", AgyPath: agy, Args: []string{"-p", "x"},
		StartedAt: time.Now(), Timeout: time.Minute,
	})
	errCh := make(chan error, 1)
	go func() { errCh <- Run(dir) }()
	waitForCaptureFiles(t, dir)
	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatalf("self-SIGTERM: %v", err)
	}
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return on the external termination")
	}
	if _, err := os.ReadFile(jobstore.ExitCodePath(dir)); !os.IsNotExist(err) {
		t.Fatalf("exit_code must be absent on an external stop (restore decides interrupted), got err=%v", err)
	}
}

// TestSupervisorAgySIGTERMDeathWithoutCancelSentinelLeavesSentinelAbsent is the
// F-08 race pinned deterministically. A systemd stop SIGTERMs the whole control
// group at once, so agy can be reaped BEFORE the supervisor has classified the
// same signal: externalStop then never closes, and the old classification fell
// through to resolveExitCode(143) and misreported the infrastructure stop as a
// cancelled job. Here the test delivers the SIGTERM straight to the fake agy
// (its pid comes from the PidFile the script writes) and never signals the
// supervisor, which is exactly the losing interleaving without having to race
// two signals. The exit-code sentinel must stay absent so the manager's restore
// classifies the job as interrupted, never as a fabricated cancel. This test
// goes red on the pre-fix classification (it wrote ExitSIGTERM), on removing
// the sigtermDeath condition, and on a sigtermDeath stub that returns false.
func TestSupervisorAgySIGTERMDeathWithoutCancelSentinelLeavesSentinelAbsent(t *testing.T) {
	dir := t.TempDir()
	pidFile := filepath.Join(dir, "agy.pid")
	agy := testutil.WriteFakeAgy(t, testutil.FakeAgy{Sleep: 600 * time.Millisecond, PidFile: pidFile})
	writeMeta(t, dir, jobstore.Meta{
		ID: "j", AgyPath: agy, Args: []string{"-p", "x"},
		StartedAt: time.Now(), Timeout: time.Minute,
	})
	errCh := make(chan error, 1)
	go func() { errCh <- Run(dir) }()
	waitForCaptureFiles(t, dir)
	pid := waitForPIDFile(t, pidFile)
	if err := syscall.Kill(pid, syscall.SIGTERM); err != nil {
		t.Fatalf("signal fake agy: %v", err)
	}
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return after agy died by SIGTERM")
	}
	if _, err := os.ReadFile(jobstore.ExitCodePath(dir)); !os.IsNotExist(err) {
		t.Fatalf("exit_code must be absent when agy died by an external SIGTERM with no cancel sentinel (restore decides interrupted), got err=%v", err)
	}
}

// TestSupervisorAgySIGTERMDeathWithCancelSentinelStillWritesSIGTERM pins the
// discriminator direction of the F-08 recheck: a SIGTERM death with the cancel
// sentinel present on disk is a manager cancel, even when the supervisor itself
// was never signaled to observe the cancel channel (the sentinel is written
// before the manager's signal, so its presence is the ground truth). The exit
// code must still be ExitSIGTERM (cancelled). This goes red on the over-broad
// fix that returns nil for every unflagged SIGTERM death without checking the
// sentinel file.
func TestSupervisorAgySIGTERMDeathWithCancelSentinelStillWritesSIGTERM(t *testing.T) {
	dir := t.TempDir()
	pidFile := filepath.Join(dir, "agy.pid")
	agy := testutil.WriteFakeAgy(t, testutil.FakeAgy{Sleep: 600 * time.Millisecond, PidFile: pidFile})
	writeMeta(t, dir, jobstore.Meta{
		ID: "j", AgyPath: agy, Args: []string{"-p", "x"},
		StartedAt: time.Now(), Timeout: time.Minute,
	})
	if err := jobstore.WriteCancelDir(dir); err != nil {
		t.Fatalf("write cancel sentinel: %v", err)
	}
	errCh := make(chan error, 1)
	go func() { errCh <- Run(dir) }()
	waitForCaptureFiles(t, dir)
	pid := waitForPIDFile(t, pidFile)
	if err := syscall.Kill(pid, syscall.SIGTERM); err != nil {
		t.Fatalf("signal fake agy: %v", err)
	}
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return after agy died by SIGTERM")
	}
	code, err := os.ReadFile(jobstore.ExitCodePath(dir))
	if err != nil {
		t.Fatalf("exit_code must be written for a cancel-gone job even when the supervisor missed the signal, got err=%v", err)
	}
	if got := strings.TrimSpace(string(code)); got != strconv.Itoa(jobstore.ExitSIGTERM) {
		t.Fatalf("exit_code = %q, want %d (manager cancel with the sentinel present)", got, jobstore.ExitSIGTERM)
	}
}

// waitForPIDFile blocks until the fake agy has written its pid, so the test can
// signal the supervised child directly.
func waitForPIDFile(t *testing.T, path string) int {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		data, err := os.ReadFile(path)
		if err == nil {
			pid, convErr := strconv.Atoi(strings.TrimSpace(string(data)))
			if convErr == nil && pid > 0 {
				return pid
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("fake agy never wrote its pid file")
	return 0
}

// waitForCaptureFiles blocks until the supervisor has created the out/err
// capture files, the documented readiness barrier: once they exist, the
// cancel handling is armed and a signal can be delivered safely.
func waitForCaptureFiles(t *testing.T, dir string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		_, outErr := os.Stat(filepath.Join(dir, "out"))
		_, errErr := os.Stat(filepath.Join(dir, "err"))
		if outErr == nil && errErr == nil {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("out/err capture files never appeared")
}

// TestSupervisorEscalatesToSIGKILL: when agy ignores SIGTERM, the supervisor
// must escalate to SIGKILL after the grace window. A tiny injected grace
// exercises the escalation in milliseconds instead of the 10s production wait.
func TestSupervisorEscalatesToSIGKILL(t *testing.T) {
	dir := t.TempDir()
	// A fake agy that traps and ignores SIGTERM, so the hard timeout's SIGTERM
	// cannot stop it; only the SIGKILL escalation can.
	agy := testutil.WriteFakeAgy(t, testutil.FakeAgy{IgnoreSIGTERM: true})
	writeMeta(t, dir, jobstore.Meta{
		ID: "j", AgyPath: agy, Args: []string{"-p", "x"},
		StartedAt: time.Now(), Timeout: 300 * time.Millisecond,
	})

	start := time.Now()
	if err := run(dir, 200*time.Millisecond, drainGrace); err != nil {
		t.Fatalf("run: %v", err)
	}
	// With the injected 200ms grace this ends in well under a second; the 10s
	// default would blow past 5s, so this also proves the injected grace was used.
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("Run took %v; the SIGKILL escalation did not fire promptly", elapsed)
	}
	// A SIGTERM-ignoring agy can only have been stopped by the escalation, and the
	// timeout override maps that kill to the timeout sentinel.
	code, _ := os.ReadFile(jobstore.ExitCodePath(dir))
	if got := strings.TrimSpace(string(code)); got != strconv.Itoa(jobstore.ExitTimeout) {
		t.Fatalf("exit_code = %q, want %d (timeout via SIGKILL escalation)", got, jobstore.ExitTimeout)
	}
}

// TestSupervisorSpawnFailureWrites127: when agy cannot be exec'd, the supervisor
// writes the spawn-failure sentinel and returns the exec error, so Status can
// report "agy did not start" rather than a bare interruption.
func TestSupervisorSpawnFailureWrites127(t *testing.T) {
	dir := t.TempDir()
	writeMeta(t, dir, jobstore.Meta{
		ID: "j", AgyPath: filepath.Join(dir, "nonexistent-agy"), Args: []string{"-p", "x"},
		StartedAt: time.Now(), Timeout: time.Minute,
	})

	if err := Run(dir); err == nil {
		t.Fatal("Run should return the spawn error when agy cannot be exec'd")
	}
	code, _ := os.ReadFile(jobstore.ExitCodePath(dir))
	if got := strings.TrimSpace(string(code)); got != strconv.Itoa(jobstore.ExitSpawnFail) {
		t.Fatalf("exit_code = %q, want %d (spawn failure)", got, jobstore.ExitSpawnFail)
	}
}

// TestSupervisorWorkerViewCwdSpawnsWithoutControlPlaneMount pins the pi
// deployment's exec contract: the worker-view cwd (/workspace/...) does not
// exist in the control plane's namespace, which binds the snapshot at the
// neutral /snapshot instead, and the supervisor must still spawn: it falls
// back to the inherited directory and hands the worker view to the generated
// wrapper through AGY_WORKER_CWD, which cds into it inside the worker
// namespace. Before that fallback the exec failed ENOENT and the job died as
// a silent 127 spawn_failed (MEASURED 2026-12-03 on the live deployment; this
// test goes red if the os.Stat fallback in run is removed).
func TestSupervisorWorkerViewCwdSpawnsWithoutControlPlaneMount(t *testing.T) {
	dir := t.TempDir()
	agy := testutil.WriteFakeAgy(t, testutil.FakeAgy{})
	writeMeta(t, dir, jobstore.Meta{
		ID: "j", AgyPath: agy, Args: []string{"-p", "x"},
		Cwd:       filepath.Join(dir, "worker-view", "sub"),
		StartedAt: time.Now(), Timeout: time.Minute,
	})
	if err := Run(dir); err != nil {
		t.Fatalf("Run should not fail when only the worker-view cwd is missing: %v", err)
	}
	code, _ := os.ReadFile(jobstore.ExitCodePath(dir))
	if got := strings.TrimSpace(string(code)); got != "0" {
		t.Fatalf("exit_code = %q, want 0 (a missing control-plane cwd must not fail the spawn)", got)
	}
}

// TestSupervisorRecordsSkippedLinesInErrFile drives a malformed agy stream
// through the real supervisor and asserts that the "skipped N unreadable
// line(s)" note persist emits reaches the job's err file, and that the valid
// result after the malformed line still survives. Everywhere else that note is
// asserted only against an in-memory buffer, so this is the one end-to-end check
// that stream corruption is actually surfaced on disk.
func TestSupervisorRecordsSkippedLinesInErrFile(t *testing.T) {
	dir := t.TempDir()
	// A fake agy that emits one undecodable line followed by a valid terminal
	// result. WriteFakeAgy only renders well-formed streams, so this run is staged
	// by hand: the script ignores its own args and prints a fixed stream, which the
	// supervisor execs and decodes from its stdout.
	agy := filepath.Join(t.TempDir(), "malformed-agy")
	script := "#!/usr/bin/env bash\n" +
		"printf '%s\\n' 'this is not a json event'\n" +
		`printf '%s\n' '{"event":"result","result":{"conversation_id":"c-1","status":"SUCCESS","response":"ok"}}'` + "\n" +
		"exit 0\n"
	if err := os.WriteFile(agy, []byte(script), 0o755); err != nil {
		t.Fatalf("write malformed agy: %v", err)
	}
	writeMeta(t, dir, jobstore.Meta{
		ID: "j", AgyPath: agy, Args: []string{"-p", "x"},
		StartedAt: time.Now(), Timeout: time.Minute,
	})

	if err := run(dir, 200*time.Millisecond, drainGrace); err != nil {
		t.Fatalf("run: %v", err)
	}

	errBytes, rerr := os.ReadFile(jobstore.ErrPath(dir))
	if rerr != nil {
		t.Fatalf("read err file: %v", rerr)
	}
	if !strings.Contains(string(errBytes), "skipped 1 unreadable line") {
		t.Fatalf("err file = %q, want it to report the one skipped line", errBytes)
	}

	// The valid result after the malformed line must still have been decoded and
	// written: corruption early in the stream must not discard the answer.
	res, rerr := jobstore.ReadResultDir(dir)
	if rerr != nil || res == nil {
		t.Fatalf("result payload missing after a malformed line: err=%v", rerr)
	}
	var r streamjson.Result
	if err := json.Unmarshal(res, &r); err != nil {
		t.Fatalf("result payload: %v", err)
	}
	if r.Response != "ok" {
		t.Fatalf("result response = %q, want ok", r.Response)
	}
}
