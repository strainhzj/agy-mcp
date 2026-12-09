//go:build linux

package supervisor

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tphakala/agy-mcp/v2/internal/jobstore"
	"github.com/tphakala/agy-mcp/v2/internal/policy"
)

// rawSpawnFixture stages a protected workspace-write job whose delegated
// cgroup is a plain test directory: the cgroupForJob hook returns a nil file
// (the supervisor then spawns through SpawnIntoCgroup's documented fd 0
// plain-fork form) and a stand-in path carrying an empty cgroup.procs. This
// exercises everything around the clone3 binding on a host without a
// delegated subtree - the handshake, preReleaseChecks, the audit phases and
// the group cleanup - while the true atomic binding keeps its own
// environment-gated coverage (proc's AGY_PROC_TEST_CGROUP test) and the real
// oracle lives in the deployment acceptance.
//
// The second result is the fake wrapper's release marker (released/refused),
// the third the cgroup stand-in root.
func rawSpawnFixture(t *testing.T, hooksDigest, access, opsdSocket string) (jobDir, marker, cgRoot string) {
	t.Helper()
	cgRoot = filepath.Join(t.TempDir(), "cgroup")
	origCg := cgroupForJob
	cgroupForJob = func(jobID string) (*os.File, string, error) {
		dir := filepath.Join(cgRoot, "job-"+jobID)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, "", err
		}
		if err := os.WriteFile(filepath.Join(dir, "cgroup.procs"), nil, 0o600); err != nil {
			return nil, "", err
		}
		// A nil file selects the plain-fork spawn; production never passes
		// fd 0 (see the hook's contract in cgroup_linux.go).
		return nil, dir, nil
	}
	t.Cleanup(func() { cgroupForJob = origCg })

	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".git", "config"), []byte("[core]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, ".agents"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".agents", "hooks.json"), []byte(`{"before":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if hooksDigest == "" {
		hooksDigest = policy.HooksDigest(root)
	}

	// The fake wrapper stands in for the generated agy-wrapped: it blocks on
	// the fd 3 handshake exactly like the real one, exits 125 on anything
	// but G, and leaves a marker saying whether it was released.
	marker = filepath.Join(t.TempDir(), "marker")
	wrapper := filepath.Join(t.TempDir(), "fake-agy-wrapped")
	script := "#!/bin/sh\n" +
		"tok=$(dd bs=1 count=1 <&3 2>/dev/null) || true\n" +
		"if [ \"$tok\" != G ]; then echo refused > \"" + marker + "\"; exit 125; fi\n" +
		"echo \"released ${AGY_WORKER_OPS_JOB_ID:-none}\" > \"" + marker + "\"\n" +
		"echo '{\"event\":\"result\",\"result\":{\"status\":\"SUCCESS\",\"response\":\"ok\"}}'\n" +
		"exit 0\n"
	if err := os.WriteFile(wrapper, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	state := t.TempDir()
	jobDir = filepath.Join(state, "jobs", "j")
	if err := os.MkdirAll(jobDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := jobstore.WriteOwnershipFile(jobDir, []byte(`{"profile":"pi","project_id":"p","instance_id":"i"}`)); err != nil {
		t.Fatal(err)
	}
	writeMeta(t, jobDir, jobstore.Meta{
		ID: "j", AgyPath: wrapper, Args: []string{"-p", "x"}, StartedAt: time.Now(),
		Access: access, OpsdSocket: opsdSocket, Cwd: root, HooksSHA256: hooksDigest,
	})
	return jobDir, marker, cgRoot
}

// markerText reads the fake wrapper's release marker.
func markerText(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("marker missing: %v", err)
	}
	return strings.TrimSpace(string(b))
}

// TestRawSpawnChainReleasesAndCleansUp pins the activated atomic-spawn
// chain end to end: the worker is born behind the handshake, is released
// with G, the audit trail closes with released before the terminal phase,
// and the delegated group stand-in is removed once the worker is reaped.
// Breaking the handshake release ordering, the audit phases or the cleanup
// turns this red.
func TestRawSpawnChainReleasesAndCleansUp(t *testing.T) {
	jobDir, marker, cgRoot := rawSpawnFixture(t, "", "workspace-write", "")

	if err := Run(jobDir); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if got := markerText(t, marker); got != "released none" {
		t.Fatalf("worker marker = %q, want \"released none\" (no ops id on a write job)", got)
	}
	code, err := os.ReadFile(jobstore.ExitCodePath(jobDir))
	if err != nil || string(code) != "0" {
		t.Fatalf("exit sentinel = %q (%v), want 0", code, err)
	}
	phases, err := os.ReadFile(filepath.Join(jobDir, "audit.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"spawned"`, `"released"`, `"terminal"`, `"audit_complete":true`} {
		if !strings.Contains(string(phases), want) {
			t.Fatalf("audit trail missing %s: %s", want, phases)
		}
	}
	// The group stand-in is gone: the sweep unlinked the empty procs file
	// and removed the directory after the reap.
	if _, err := os.Stat(filepath.Join(cgRoot, "job-j")); !os.IsNotExist(err) {
		t.Fatalf("cgroup stand-in survived the run (stat err %v)", err)
	}
}

// TestRawSpawnChainRefusesWithoutRelease pins the refusal half: a workspace
// whose hooks digest does not match the on-disk tree must fail the job at
// the pre-release gate - the wrapper sees EOF on fd 3 and exits 125 without
// producing any stream output, the sentinel is ExitSpawnFail, the trail
// closes with the refused phase, and the group stand-in is still removed
// (no residue).
func TestRawSpawnChainRefusesWithoutRelease(t *testing.T) {
	jobDir, marker, cgRoot := rawSpawnFixture(t, "stale-digest", "workspace-write", "")

	if err := Run(jobDir); err == nil {
		t.Fatal("Run succeeded past a pre-release refusal")
	}
	if got := markerText(t, marker); got != "refused" {
		t.Fatalf("worker marker = %q, want refused", got)
	}
	code, err := os.ReadFile(jobstore.ExitCodePath(jobDir))
	if err != nil || string(code) != "127" {
		t.Fatalf("exit sentinel = %q (%v), want 127 (ExitSpawnFail)", code, err)
	}
	phases, err := os.ReadFile(filepath.Join(jobDir, "audit.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"spawned"`, `"refused"`, `"audit_complete":true`} {
		if !strings.Contains(string(phases), want) {
			t.Fatalf("audit trail missing %s: %s", want, phases)
		}
	}
	if strings.Contains(string(phases), `"released"`) {
		t.Fatalf("audit trail released a refused worker: %s", phases)
	}
	if _, err := os.Stat(filepath.Join(cgRoot, "job-j")); !os.IsNotExist(err) {
		t.Fatalf("cgroup stand-in survived the refusal (stat err %v)", err)
	}
}

// TestRawSpawnPassesOpsJobIDOnlyToOpsJobs pins the G4 wiring: a protected
// ops job with a gateway socket hands its job id to the generated wrapper
// (which binds the job's own socket from it and unsets the variable), a
// write job with the same socket configured does not, and a job id that is
// not a safe worker spelling is dropped rather than reaching the wrapper.
func TestRawSpawnPassesOpsJobIDOnlyToOpsJobs(t *testing.T) {
	t.Run("ops job carries the id", func(t *testing.T) {
		jobDir, marker, _ := rawSpawnFixture(t, "", "ops", "/run/agy-ops/ctl.sock")
		if err := Run(jobDir); err != nil {
			t.Fatalf("Run: %v", err)
		}
		if got := markerText(t, marker); got != "released j" {
			t.Fatalf("worker marker = %q, want \"released j\"", got)
		}
	})
	t.Run("write job carries none", func(t *testing.T) {
		jobDir, marker, _ := rawSpawnFixture(t, "", "workspace-write", "/run/agy-ops/ctl.sock")
		if err := Run(jobDir); err != nil {
			t.Fatalf("Run: %v", err)
		}
		if got := markerText(t, marker); got != "released none" {
			t.Fatalf("worker marker = %q, want \"released none\"", got)
		}
	})
	t.Run("unsafe ids never reach the wrapper", func(t *testing.T) {
		for _, tc := range []struct {
			id   string
			want bool
		}{{"j", true}, {"job-1.2_3", true}, {"", false}, {"../escape", false}, {"white space", false}, {"A_UPPER", false}, {strings.Repeat("j", 65), false}} {
			if got := safeWorkerJobID(tc.id); got != tc.want {
				t.Fatalf("safeWorkerJobID(%q) = %v, want %v", tc.id, got, tc.want)
			}
		}
	})
}
