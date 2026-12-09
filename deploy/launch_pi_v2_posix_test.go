//go:build !windows

package deploy_test

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func writeExecutable(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
}

// runWrapperForAccess executes the generated agy-wrapped once at the given
// access level and returns the fake bwrap argument log plus the run error.
// tok is the single byte handed to the worker's fd 3 (the handshake the
// supervisor releases write and ops workers with); an empty tok means no fd
// 3 content at all (/dev/null, so the handshake read sees EOF).
func runWrapperForAccess(t *testing.T, stage, root, access, tok string, extraEnv ...string) (string, error) {
	t.Helper()
	logPath := filepath.Join(t.TempDir(), "bwrap.log")
	cmd := exec.Command(filepath.Join(stage, "bin", "agy-wrapped"), "-p", "test")
	cmd.Env = append(os.Environ(),
		"FAKE_STAGE="+stage, "FAKE_BWRAP_LOG="+logPath,
		"PATH="+filepath.Join(root, "bin")+":"+os.Getenv("PATH"),
		"PI_BWRAP="+filepath.Join(root, "bin", "bwrap"),
		"AGY_WORKER_ACCESS="+access,
	)
	cmd.Env = append(cmd.Env, extraEnv...)
	var tokFile *os.File
	var err error
	if tok == "" {
		tokFile, err = os.Open(os.DevNull) // EOF on fd 3
	} else {
		tokFile, err = os.CreateTemp(t.TempDir(), "tok")
		if err == nil {
			if _, werr := tokFile.WriteString(tok); werr != nil {
				t.Fatal(werr)
			}
			if _, serr := tokFile.Seek(0, 0); serr != nil {
				t.Fatal(serr)
			}
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tokFile.Close() })
	cmd.ExtraFiles = []*os.File{tokFile} // becomes the worker's fd 3
	out, runErr := cmd.CombinedOutput()
	log, logErr := os.ReadFile(logPath)
	if runErr == nil && logErr != nil {
		t.Fatalf("wrapper access=%s ran but the bwrap log is missing: %v", access, logErr)
	}
	_ = out
	return string(log), runErr
}

func runLauncherFixture(t *testing.T, kind string) (control, served, stage string) {
	return runLauncherFixtureWithAccess(t, kind, "read-only")
}

func runLauncherFixtureWithAccess(t *testing.T, kind, access string) (control, served, stage string) {
	t.Helper()
	root := t.TempDir()
	source := filepath.Join(root, "source")
	control = filepath.Join(root, "control")
	served = filepath.Join(root, "served")
	state := filepath.Join(root, "state")
	bin := filepath.Join(root, "bin")
	for _, dir := range []string{source, bin} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, args := range [][]string{{"init", "-q"}, {"config", "user.name", "test"}, {"config", "user.email", "test@example.com"}} {
		cmd := exec.Command("git", args...)
		cmd.Dir = source
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
	}
	if err := os.WriteFile(filepath.Join(source, "README.md"), []byte("source\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(source, ".agents"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(source, ".agents", "hooks.json"), []byte(`{"test":{}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"add", "."}, {"commit", "-qm", "seed"}} {
		cmd := exec.Command("git", args...)
		cmd.Dir = source
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
	}
	if kind == "snapshot" {
		if err := os.MkdirAll(served, 0o755); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command("tar", "-C", source, "-cf", "-", ".").Output(); err != nil {
			t.Fatal(err)
		} else {
			cmd := exec.Command("tar", "-C", served, "-xf", "-")
			cmd.Stdin = strings.NewReader(string(out))
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("snapshot fixture: %v: %s", err, out)
			}
		}
	}
	writeExecutable(t, filepath.Join(bin, "agy"), "#!/bin/sh\nif [ \"${1:-}\" = --version ]; then echo 1.5.25; exit 0; fi\necho '{\"event\":\"result\",\"result\":{\"status\":\"SUCCESS\",\"response\":\"ok\"}}'\n")
	writeExecutable(t, filepath.Join(bin, "agy-mcp"), "#!/bin/sh\nprintf 'SERVER_ACL=%s\\n' \"${AGY_MCP_CLIENT_ACL:-}\"\nprintf 'SERVER_MARKER=%s\\n' \"${AGY_MCP_OPS_ISSUED_FILE:-}\"\nexit 0\n")
	writeExecutable(t, filepath.Join(bin, "bwrap"), "#!/bin/bash\necho \"$@\" >> \"${FAKE_BWRAP_LOG:-/tmp/fakebwrap.log}\"\nif [ \"${1:-}\" = --help ]; then echo --size; exit 0; fi\ncount=0\nfor arg in \"$@\"; do\n  if [ \"$arg\" = -- ]; then break; fi\n  count=$((count+1))\ndone\nif [ \"$count\" -lt \"$#\" ]; then\n  shift $((count+1))\n  if [ \"${1:-}\" = /bin/sh ] && [ -n \"${2:-}\" ]; then\n    script=$2\n    case \"$script\" in /stage/*) script=\"$FAKE_STAGE${script#/stage}\" ;; esac\n    sed -i \"s|/stage|$FAKE_STAGE|g\" \"$script\"\n    shift 2\n    set -- /bin/sh \"$script\" \"$@\"\n  fi\n  args=()\n  for arg in \"$@\"; do\n    case \"$arg\" in\n      /stage/*) arg=\"$FAKE_STAGE${arg#/stage}\" ;;\n      *\"/agy/agy\"*) arg=${arg//\\/agy\\/agy/$FAKE_STAGE/bin/agy-real} ;;\n    esac\n    args+=(\"$arg\")\n  done\n  exec \"${args[@]}\"\nfi\nfor last in \"$@\"; do :; done\nexec \"$last\"\n")
	acl := filepath.Join(root, "acl.json")
	if err := os.WriteFile(acl, []byte(`{"schema_version":1,"callers":[{"caller_id":"main","token_sha256":"`+strings.Repeat("a", 64)+`","max_access":"workspace-write"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(control, "interlock", "ops-issued")
	env := append(os.Environ(),
		"PATH="+bin+":"+os.Getenv("PATH"),
		"PI_PROJECT_ID=test", "PI_SNAPSHOT_DIR="+served, "PI_STATE_DIR="+state, "PI_CONTROL_DIR="+control,
		"PI_LISTEN_ADDR=127.0.0.9:8766", "PI_ALLOWED_HOSTS=127.0.0.9:8766",
		"PI_BWRAP="+filepath.Join(bin, "bwrap"), "PI_AGY_BIN="+filepath.Join(bin, "agy"), "PI_AGY_MCP_BIN="+filepath.Join(bin, "agy-mcp"),
		"PI_AGY_CONFIG_DIR=", "PI_WORKSPACE_KIND="+kind, "PI_ACCESS_CEILING="+access, "PI_WORKSPACE_SRC="+source,
		"PI_CLIENT_ACL="+acl, "AGY_MCP_GIT_BIN=/usr/bin/git", "AGY_MCP_OPS_ISSUED_FILE="+marker,
		"PI_WORKSPACE_MIN_FREE=1", "FAKE_STAGE="+filepath.Join(control, "stage"), "FAKE_BWRAP_LOG="+filepath.Join(root, "bwrap.log"),
	)
	if out, err := exec.Command(filepath.Join(bin, "bwrap"), "--ro-bind", "/", "/", "/bin/true").CombinedOutput(); err != nil {
		t.Fatalf("fake bwrap self-test: %v: %s", err, out)
	}
	cmd := exec.Command("sh", "launch-pi.sh")
	cmd.Dir = "."
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		if log, logErr := os.ReadFile(filepath.Join(root, "bwrap.log")); logErr == nil {
			t.Logf("fake bwrap calls: %s", log)
		}
		t.Fatalf("launcher %s: %v\n%s", kind, err, out)
	}
	return control, served, filepath.Join(control, "stage")
}

func TestLauncherV2CopyManifestAndWrapper(t *testing.T) {
	control, served, stage := runLauncherFixtureWithAccess(t, "copy", "workspace-write")
	manifest, err := os.ReadFile(filepath.Join(control, "project-manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"schema_version":2`, `"workspace_kind":"copy"`, `"access_ceiling":"workspace-write"`, `"workspace_epoch":"sha256:`} {
		if !strings.Contains(string(manifest), want) {
			t.Fatalf("manifest missing %s: %s", want, manifest)
		}
	}
	record, err := os.ReadFile(filepath.Join(served, "..", "state", "instance.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(record), `"contract":2`) || !strings.Contains(string(record), `"workspace_epoch"`) {
		t.Fatalf("contract-2 record = %s", record)
	}
	if b, err := os.ReadFile(filepath.Join(served, "README.md")); err != nil || string(b) != "source\n" {
		t.Fatalf("copy did not materialize source: %q (%v)", b, err)
	}
	if _, err := os.Stat(filepath.Join(stage, "client-acl.json")); err != nil {
		t.Fatal(err)
	}
	wrapper, err := os.ReadFile(filepath.Join(stage, "bin", "agy-wrapped"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`root_flag="--ro-bind"`, `--ro-bind /stage/git-config /workspace/.git/config`, `--ro-bind /stage/hooks /workspace/.agents`, `--tmpfs /gocache`, `unset AGY_WORKER_ACCESS`} {
		if !strings.Contains(string(wrapper), want) {
			t.Fatalf("wrapper missing %q", want)
		}
	}
	outer, err := os.ReadFile(filepath.Join(filepath.Dir(control), "bwrap.log"))
	if err != nil || !strings.Contains(string(outer), "--bind "+served+" /snapshot") {
		t.Fatalf("outer workspace bind is not RW: %q (%v)", outer, err)
	}
}

func TestLauncherV1KeepsReadOnlyWrapperShape(t *testing.T) {
	control, _, stage := runLauncherFixture(t, "snapshot")
	manifest, err := os.ReadFile(filepath.Join(control, "project-manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(manifest), `"schema_version":1`) || strings.Contains(string(manifest), "workspace_kind") {
		t.Fatalf("v1 manifest drifted: %s", manifest)
	}
	wrapper, err := os.ReadFile(filepath.Join(stage, "bin", "agy-wrapped"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(wrapper), "--ro-bind /snapshot /workspace") || strings.Contains(string(wrapper), "root_flag") || strings.Contains(string(wrapper), "AGY_WORKER_ACCESS") {
		t.Fatalf("v1 wrapper drifted: %s", wrapper)
	}
}

func TestLauncherV2WrapperSelectsRootAccess(t *testing.T) {
	control, _, stage := runLauncherFixtureWithAccess(t, "copy", "workspace-write")
	root := filepath.Dir(control)
	// Released with G: the write wrapper selects the RW root and runs agy.
	log, err := runWrapperForAccess(t, stage, root, "workspace-write", "G")
	if err != nil {
		t.Fatalf("write wrapper: %v", err)
	}
	if !strings.Contains(log, "--bind /snapshot /workspace") {
		t.Fatalf("write wrapper did not select RW root: %s", log)
	}
	if !strings.Contains(log, "--ro-bind /stage/git-config /workspace/.git/config") {
		t.Fatalf("write wrapper lost the RO config overlay: %s", log)
	}
	// EOF on fd 3 (a refusal never sent a byte): exit 125 and agy never runs.
	log, err = runWrapperForAccess(t, stage, root, "workspace-write", "")
	if err == nil {
		t.Fatal("EOF handshake released the worker")
	}
	if log != "" {
		t.Fatalf("refused worker reached bwrap: %s", log)
	}
	// A wrong byte refuses too.
	log, err = runWrapperForAccess(t, stage, root, "workspace-write", "X")
	if err == nil {
		t.Fatal("wrong handshake byte released the worker")
	}
	if log != "" {
		t.Fatalf("refused worker reached bwrap: %s", log)
	}
	// An invalid access level is refused by the selector itself.
	if _, err = runWrapperForAccess(t, stage, root, "invalid", ""); err == nil {
		t.Fatal("invalid access level was accepted")
	}
	// A read-only worker never touches fd 3: no token, and the RO root.
	log, err = runWrapperForAccess(t, stage, root, "read-only", "")
	if err != nil {
		t.Fatalf("read-only wrapper: %v", err)
	}
	if !strings.Contains(log, "--ro-bind /snapshot /workspace") {
		t.Fatalf("read-only wrapper did not select the RO root: %s", log)
	}
	// G4 negative control on a non-ops instance: an ops-level job (which the
	// manager would never resolve here) with a job id still gets NO ops
	// socket and no agy-ops binary - the stage never carries them.
	wrapper, err := os.ReadFile(filepath.Join(stage, "bin", "agy-wrapped"))
	if err != nil {
		t.Fatal(err)
	}
	for _, unwanted := range []string{"/agy/agy-ops", "  $ops_bind \\"} {
		if strings.Contains(string(wrapper), unwanted) {
			t.Fatalf("non-ops wrapper carries ops wiring %q: %s", unwanted, wrapper)
		}
	}
	if !strings.Contains(string(wrapper), `ops_bind=""`) || !strings.Contains(string(wrapper), `unset AGY_WORKER_CWD AGY_SESSION_IN AGY_SESSION_OUT AGY_WORKER_OPS_JOB_ID`) {
		t.Fatalf("wrapper lost the ops_bind guard or the job-id unset: %s", wrapper)
	}
	opsLog, err := runWrapperForAccess(t, stage, root, "ops", "G", "AGY_WORKER_OPS_JOB_ID=j1")
	if err != nil {
		t.Fatalf("ops wrapper on non-ops instance: %v", err)
	}
	if strings.Contains(opsLog, "/run/agy-ops/job.sock") {
		t.Fatalf("non-ops instance bound an ops socket: %s", opsLog)
	}
}

func launcherFixtureEnv(root, kind, access string) []string {
	bin := filepath.Join(root, "bin")
	control := filepath.Join(root, "control")
	return append(os.Environ(),
		"PATH="+bin+":"+os.Getenv("PATH"),
		"PI_PROJECT_ID=test", "PI_SNAPSHOT_DIR="+filepath.Join(root, "served"), "PI_STATE_DIR="+filepath.Join(root, "state"), "PI_CONTROL_DIR="+control,
		"PI_LISTEN_ADDR=127.0.0.9:8766", "PI_ALLOWED_HOSTS=127.0.0.9:8766",
		"PI_BWRAP="+filepath.Join(bin, "bwrap"), "PI_AGY_BIN="+filepath.Join(bin, "agy"), "PI_AGY_MCP_BIN="+filepath.Join(bin, "agy-mcp"),
		"PI_AGY_CONFIG_DIR=", "PI_WORKSPACE_KIND="+kind, "PI_ACCESS_CEILING="+access, "PI_WORKSPACE_SRC="+filepath.Join(root, "source"),
		"PI_CLIENT_ACL="+filepath.Join(root, "acl.json"), "AGY_MCP_GIT_BIN=/usr/bin/git", "AGY_MCP_OPS_ISSUED_FILE="+filepath.Join(control, "interlock", "ops-issued"),
		"PI_WORKSPACE_MIN_FREE=1", "FAKE_STAGE="+filepath.Join(control, "stage"), "FAKE_BWRAP_LOG="+filepath.Join(root, "bwrap.log"),
	)
}

func treeDigest(t *testing.T, root string) string {
	t.Helper()
	h := sha256.New()
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		fmt.Fprintf(h, "%s:%v:", rel, entry.IsDir())
		if !entry.IsDir() {
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			h.Write(b)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}

func TestLauncherRefusesPopulatedCgroupBeforeStaging(t *testing.T) {
	control, _, stage := runLauncherFixtureWithAccess(t, "copy", "workspace-write")
	root := filepath.Dir(control)
	cgroup := filepath.Join(root, "cgroup")
	stale := filepath.Join(cgroup, "jobs", "stale")
	if err := os.MkdirAll(stale, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stale, "cgroup.events"), []byte("populated 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cgroup, "cgroup.procs"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(stage, "SENTINEL")
	if err := os.WriteFile(sentinel, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	before := treeDigest(t, stage)
	env := append(launcherFixtureEnv(root, "copy", "workspace-write"), "PI_CGROUP="+cgroup)
	cmd := exec.Command("sh", "launch-pi.sh")
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "cgroup is not empty") {
		t.Fatalf("populated cgroup launch = %v, %s", err, out)
	}
	if after := treeDigest(t, stage); after != before {
		t.Fatal("populated cgroup launch modified the old stage")
	}
	if b, err := os.ReadFile(sentinel); err != nil || string(b) != "keep" {
		t.Fatalf("stage sentinel = %q (%v)", b, err)
	}
}

// TestLauncherRefusesProcessesInCgroupProcsBeforeStaging pins the
// cgroup.procs half of the leftover check: the v2 interface has no populated
// field on every host (MEASURED, W0-8), so processes listed in any job
// group's cgroup.procs refuse the launch on their own - a fixture shaped
// like such a host (populated procs, absent or empty-0 events) must still
// die before touching the stage.
func TestLauncherRefusesProcessesInCgroupProcsBeforeStaging(t *testing.T) {
	control, _, stage := runLauncherFixtureWithAccess(t, "copy", "workspace-write")
	root := filepath.Dir(control)
	cgroup := filepath.Join(root, "cgroup")
	stale := filepath.Join(cgroup, "jobs", "stale")
	if err := os.MkdirAll(stale, 0o755); err != nil {
		t.Fatal(err)
	}
	// The delegated root itself looks healthy (writable procs file); only
	// the job group under it carries the leftover processes.
	if err := os.WriteFile(filepath.Join(cgroup, "cgroup.procs"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	// The leftover-host shape: a populated procs file, and either no events
	// file at all (kernels without the field) or one reporting empty.
	if err := os.WriteFile(filepath.Join(stale, "cgroup.procs"), []byte("424242\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stale, "cgroup.events"), []byte("populated 0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(stage, "SENTINEL")
	if err := os.WriteFile(sentinel, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	before := treeDigest(t, stage)
	env := append(launcherFixtureEnv(root, "copy", "workspace-write"), "PI_CGROUP="+cgroup)
	cmd := exec.Command("sh", "launch-pi.sh")
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "cgroup is not empty") {
		t.Fatalf("populated-procs cgroup launch = %v, %s", err, out)
	}
	if after := treeDigest(t, stage); after != before {
		t.Fatal("populated-procs cgroup launch modified the old stage")
	}
	if b, err := os.ReadFile(sentinel); err != nil || string(b) != "keep" {
		t.Fatalf("stage sentinel = %q (%v)", b, err)
	}
}

func TestLauncherSecondInstancePreservesLiveStage(t *testing.T) {
	control, _, stage := runLauncherFixtureWithAccess(t, "copy", "workspace-write")
	root := filepath.Dir(control)
	writeExecutable(t, filepath.Join(root, "bin", "agy-mcp"), "#!/bin/sh\ntouch \"$(dirname \"$0\")/server-ready\"\nsleep 30\n")
	cmd := exec.Command("sh", "launch-pi.sh")
	cmd.Dir = "."
	cmd.Env = launcherFixtureEnv(root, "copy", "workspace-write")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); _ = cmd.Wait() }()
	ready := filepath.Join(stage, "bin", "server-ready")
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(ready); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if _, err := os.Stat(ready); err != nil {
		t.Fatal("first launcher did not reach the held server")
	}
	before := treeDigest(t, stage)
	logPath := filepath.Join(root, "bwrap.log")
	logBefore, _ := os.ReadFile(logPath)
	second := exec.Command("sh", "launch-pi.sh")
	second.Env = launcherFixtureEnv(root, "copy", "workspace-write")
	out, err := second.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "already owns") {
		t.Fatalf("second launcher = %v, %s", err, out)
	}
	if after := treeDigest(t, stage); after != before {
		t.Fatal("second launcher modified the live stage")
	}
	logAfter, _ := os.ReadFile(logPath)
	if string(logAfter) != string(logBefore) {
		t.Fatal("second launcher ran another probe")
	}
}

func TestLauncherCopyReadOnlyOmitsWriteAdmissionEnvironment(t *testing.T) {
	control, _, stage := runLauncherFixtureWithAccess(t, "copy", "read-only")
	launch, err := os.ReadFile(filepath.Join(stage, "launch.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(launch), "AGY_MCP_WORKSPACE_MIN_FREE") {
		t.Fatalf("copy+RO launch still exports the write admission threshold: %s", launch)
	}
	manifest, err := os.ReadFile(filepath.Join(control, "project-manifest.json"))
	if err != nil || !strings.Contains(string(manifest), `"access_ceiling":"read-only"`) {
		t.Fatalf("copy+RO manifest = %s (%v)", manifest, err)
	}
}

func launcherFixtureEnvWithMounts(root, kind, access, mounts string) []string {
	return append(launcherFixtureEnv(root, kind, access), "PI_MOUNTS="+mounts)
}

func TestLauncherMountsManifestAndWrapper(t *testing.T) {
	control, _, stage := runLauncherFixtureWithAccess(t, "copy", "workspace-write")
	root := filepath.Dir(control)
	docs := filepath.Join(root, "docs")
	build := filepath.Join(root, "build")
	for _, dir := range []string{docs, build} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	sentinel := filepath.Join(docs, "sentinel.txt")
	if err := os.WriteFile(sentinel, []byte("docs"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Recompute PI_SNAPSHOT_DIR the way the fixture does: the fixture uses
	// root/served. Re-running the launcher with mounts must preserve
	// everything else.
	env := launcherFixtureEnvWithMounts(root, "copy", "workspace-write",
		"docs:"+docs+":ro:read-only;build:"+build+":rw:workspace-write")
	for i, kv := range env {
		if strings.HasPrefix(kv, "PI_SNAPSHOT_DIR=") {
			env[i] = "PI_SNAPSHOT_DIR=" + filepath.Join(root, "served")
		}
	}
	cmd := exec.Command("sh", "launch-pi.sh")
	cmd.Dir = "."
	cmd.Env = env
	// The second run hits the launcher instance lock; run against a control
	// dir copy instead by simulating a fresh deployment with the same tree.
	control2 := filepath.Join(root, "control-mounts")
	state2 := filepath.Join(root, "state-mounts")
	if err := os.MkdirAll(filepath.Join(root, "served", ".agents"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(control2, 0o700); err != nil {
		t.Fatal(err)
	}
	for i, kv := range env {
		if strings.HasPrefix(kv, "PI_CONTROL_DIR="+filepath.Join(root, "control")) {
			env[i] = "PI_CONTROL_DIR=" + control2
		}
		if strings.HasPrefix(kv, "PI_STATE_DIR="+filepath.Join(root, "state")) {
			env[i] = "PI_STATE_DIR=" + state2
		}
		if strings.HasPrefix(kv, "AGY_MCP_OPS_ISSUED_FILE="+filepath.Join(root, "control", "interlock", "ops-issued")) {
			env[i] = "AGY_MCP_OPS_ISSUED_FILE=" + filepath.Join(control2, "interlock", "ops-issued")
		}
		if strings.HasPrefix(kv, "FAKE_STAGE="+filepath.Join(root, "control", "stage")) {
			env[i] = "FAKE_STAGE=" + filepath.Join(control2, "stage")
		}
		if strings.HasPrefix(kv, "FAKE_BWRAP_LOG="+filepath.Join(root, "bwrap.log")) {
			env[i] = "FAKE_BWRAP_LOG=" + filepath.Join(root, "bwrap-mounts.log")
		}
	}
	cmd.Env = env
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("mounts launcher: %v\n%s", err, out)
	}
	manifest, err := os.ReadFile(filepath.Join(control2, "project-manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`"read_only":true,"min_access":"read-only"`,
		`"read_only":false,"min_access":"workspace-write"`,
	} {
		if !strings.Contains(string(manifest), want) {
			t.Fatalf("manifest missing %s: %s", want, manifest)
		}
	}
	// A substring check alone once let an invalid array body (a stray
	// sentinel token) through; parse the manifest for real.
	var parsed struct {
		Mounts []struct {
			ID        string `json:"id"`
			HostPath  string `json:"host_path"`
			ReadOnly  bool   `json:"read_only"`
			MinAccess string `json:"min_access"`
		} `json:"mounts"`
	}
	if err := json.Unmarshal(manifest, &parsed); err != nil {
		t.Fatalf("manifest is not valid JSON: %v: %s", err, manifest)
	}
	if len(parsed.Mounts) != 2 || parsed.Mounts[0].ID != "docs" || parsed.Mounts[1].ID != "build" {
		t.Fatalf("mounts parse = %+v", parsed.Mounts)
	}
	wrapper, err := os.ReadFile(filepath.Join(control2, "stage", "bin", "agy-wrapped"))
	if err != nil {
		t.Fatal(err)
	}
	// The binds are conditional in the generated wrapper (per-mount rank
	// blocks), so the text only proves the block exists; the fake-bwrap
	// runtime log below proves the filtering. Deleting the rank filter turns
	// the runtime assertions red.
	for _, want := range []string{"--ro-bind " + docs + " /mounts/docs", "if [ \"$arank\" -ge 1 ]; then"} {
		if !strings.Contains(string(wrapper), want) {
			t.Fatalf("wrapper missing mount block %q: %s", want, wrapper)
		}
	}
	outer, err := os.ReadFile(filepath.Join(root, "bwrap-mounts.log"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"--bind " + docs + " " + docs, "--bind " + build + " " + build} {
		if !strings.Contains(string(outer), want) {
			t.Fatalf("outer namespace missing mount bind %s: %s", want, outer)
		}
	}
	// Per-access runtime filtering (G1): the mounts a worker receives follow
	// its own admission level, not the instance ceiling.
	mountFilteringAtRuntime(t, filepath.Join(control2, "stage"), root, docs, build)
	_ = stage
}

// mountFilteringAtRuntime executes the generated wrapper once per access
// level and pins what each level may receive: read-only gets the ro mount
// only, workspace-write gets ro+rw, ops gets everything its rows allow.
func mountFilteringAtRuntime(t *testing.T, stage, root, docs, build string) {
	t.Helper()
	roLog, err := runWrapperForAccess(t, stage, root, "read-only", "")
	if err != nil {
		t.Fatalf("read-only wrapper run: %v", err)
	}
	if !strings.Contains(roLog, "--ro-bind "+docs+" /mounts/docs") {
		t.Fatalf("read-only wrapper lost the ro docs mount: %s", roLog)
	}
	if strings.Contains(roLog, "/mounts/build") {
		t.Fatalf("read-only wrapper leaked the rw build mount: %s", roLog)
	}
	rwLog, err := runWrapperForAccess(t, stage, root, "workspace-write", "G")
	if err != nil {
		t.Fatalf("workspace-write wrapper run: %v", err)
	}
	if !strings.Contains(rwLog, "--ro-bind "+docs+" /mounts/docs") || !strings.Contains(rwLog, "--bind "+build+" /mounts/build") {
		t.Fatalf("workspace-write wrapper lost its mounts: %s", rwLog)
	}
	// An ops-level job (access above the ceiling would be refused by the
	// manager; the wrapper only sees the resolved level) gets everything its
	// rows allow, including the barrier handshake.
	opsLog, err := runWrapperForAccess(t, stage, root, "ops", "G")
	if err != nil {
		t.Fatalf("ops wrapper run: %v", err)
	}
	if !strings.Contains(opsLog, "--bind "+build+" /mounts/build") {
		t.Fatalf("ops wrapper lost the rw build mount: %s", opsLog)
	}
}

// unixSocketAvailable reports whether this environment can create a unix
// socket at all (the pi sandbox blocks socket(2)); the ops-ceiling fixture
// needs a real opsd socket to launch.
func unixSocketAvailable(t *testing.T) bool {
	t.Helper()
	l, err := net.Listen("unix", filepath.Join(t.TempDir(), "probe.sock"))
	if err != nil {
		return false
	}
	_ = l.Close()
	return true
}

// TestLauncherMountsOpsRowNeedsOpsCeiling covers the third rank end to end:
// an ops-ceiling instance with a docs:ro:read-only, build:rw:workspace-write,
// opsdir:rw:ops mount set. An ops job receives all three (rw rows rw), a
// workspace-write job loses opsdir, and a read-only job keeps only docs.
func TestLauncherMountsOpsRowNeedsOpsCeiling(t *testing.T) {
	if !unixSocketAvailable(t) {
		t.Skip("unix sockets unavailable (socket(2) blocked); the ops ceiling needs a real opsd socket")
	}
	control, _, _ := runLauncherFixtureWithAccess(t, "copy", "workspace-write")
	root := filepath.Dir(control)
	docs, build, opsdir := filepath.Join(root, "docs"), filepath.Join(root, "build"), filepath.Join(root, "opsdir")
	for _, dir := range []string{docs, build, opsdir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	sockDir := filepath.Join(root, "opsd")
	if err := os.MkdirAll(sockDir, 0o755); err != nil {
		t.Fatal(err)
	}
	sock, err := net.Listen("unix", filepath.Join(sockDir, "ctl.sock"))
	if err != nil {
		t.Fatalf("opsd socket fixture: %v", err)
	}
	t.Cleanup(func() { _ = sock.Close() })
	// A second, real unix socket plays the job's own gateway socket: the
	// wrapper must bind exactly this one file when the supervisor handed it
	// the job id, and nothing for other access levels.
	jobSockDir := filepath.Join(root, "opsd-jobs")
	if err := os.MkdirAll(jobSockDir, 0o700); err != nil {
		t.Fatal(err)
	}
	jobSock, err := net.Listen("unix", filepath.Join(jobSockDir, "j1.sock"))
	if err != nil {
		t.Fatalf("job socket fixture: %v", err)
	}
	t.Cleanup(func() { _ = jobSock.Close() })
	control2 := filepath.Join(root, "control-ops")
	state2 := filepath.Join(root, "state-ops")
	for _, dir := range []string{control2, filepath.Join(root, "served", ".agents")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	env := launcherFixtureEnvWithMounts(root, "copy", "ops",
		"docs:"+docs+":ro:read-only;build:"+build+":rw:workspace-write;opsdir:"+opsdir+":rw:ops")
	env = append(env,
		"PI_OPSD_SOCKET="+filepath.Join(sockDir, "ctl.sock"),
		"PI_OPSD_JOB_SOCKET_DIR="+jobSockDir,
	)
	for i, kv := range env {
		switch {
		case strings.HasPrefix(kv, "PI_CONTROL_DIR="):
			env[i] = "PI_CONTROL_DIR=" + control2
		case strings.HasPrefix(kv, "PI_STATE_DIR="):
			env[i] = "PI_STATE_DIR=" + state2
		case strings.HasPrefix(kv, "AGY_MCP_OPS_ISSUED_FILE="):
			env[i] = "AGY_MCP_OPS_ISSUED_FILE=" + filepath.Join(control2, "interlock", "ops-issued")
		case strings.HasPrefix(kv, "FAKE_BWRAP_LOG="):
			env[i] = "FAKE_BWRAP_LOG=" + filepath.Join(root, "bwrap-ops.log")
		case strings.HasPrefix(kv, "FAKE_STAGE="):
			// Without this the fake bwrap would sed the FIRST fixture's
			// launch.sh a second time (it is the env's FAKE_STAGE), doubling
			// every /stage path and failing the cold-start probe.
			env[i] = "FAKE_STAGE=" + filepath.Join(control2, "stage")
		}
	}
	cmd := exec.Command("sh", "launch-pi.sh")
	cmd.Dir = "."
	cmd.Env = env
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("ops-ceiling launcher: %v\n%s", err, out)
	}
	manifest, err := os.ReadFile(filepath.Join(control2, "project-manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(manifest), `"min_access":"ops"`) {
		t.Fatalf("manifest lost the ops row: %s", manifest)
	}
	// The ops stage carries the narrow worker client; the wrapper carries
	// the single-socket bind machinery.
	if _, err := os.Stat(filepath.Join(control2, "stage", "bin", "agy-ops")); err != nil {
		t.Fatalf("agy-ops not staged for the ops ceiling: %v", err)
	}
	wrapperText, err := os.ReadFile(filepath.Join(control2, "stage", "bin", "agy-wrapped"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"--ro-bind /stage/bin/agy-ops /agy/agy-ops", "  $ops_bind \\", "ops_bind=\"\"", "[ -S \"$jobs_dir/$AGY_WORKER_OPS_JOB_ID.sock\" ]"} {
		if !strings.Contains(string(wrapperText), want) {
			t.Fatalf("ops wrapper missing %q", want)
		}
	}
	opsCeilingAccessAtRuntime(t, filepath.Join(control2, "stage"), root, docs, build, opsdir, filepath.Join(jobSockDir, "j1.sock"))
}

// opsCeilingAccessAtRuntime pins what each access level may receive on an
// ops-ceiling instance: full mounts for ops (plus its own gateway socket at
// the fixed path when the job id is present), no ops mount or socket for
// workspace-write, and ro mounts only for read-only.
func opsCeilingAccessAtRuntime(t *testing.T, stage, root, docs, build, opsdir, jobSock string) {
	t.Helper()
	opsLog, err := runWrapperForAccess(t, stage, root, "ops", "G")
	if err != nil {
		t.Fatalf("ops wrapper run: %v", err)
	}
	for _, want := range []string{"--ro-bind " + docs + " /mounts/docs", "--bind " + build + " /mounts/build", "--bind " + opsdir + " /mounts/opsdir"} {
		if !strings.Contains(opsLog, want) {
			t.Fatalf("ops wrapper missing %s: %s", want, opsLog)
		}
	}
	rwLog, err := runWrapperForAccess(t, stage, root, "workspace-write", "G", "AGY_WORKER_OPS_JOB_ID=j1")
	if err != nil {
		t.Fatalf("workspace-write wrapper run: %v", err)
	}
	if strings.Contains(rwLog, "/mounts/opsdir") {
		t.Fatalf("workspace-write wrapper leaked the ops mount: %s", rwLog)
	}
	// Even with the job id handed over, a non-ops access level binds no
	// socket: the wrapper's guard keys the bind to the resolved access.
	if strings.Contains(rwLog, "/run/agy-ops/job.sock") {
		t.Fatalf("workspace-write worker bound an ops socket: %s", rwLog)
	}
	roLog, err := runWrapperForAccess(t, stage, root, "read-only", "")
	if err != nil {
		t.Fatalf("read-only wrapper run: %v", err)
	}
	if strings.Contains(roLog, "/mounts/build") || strings.Contains(roLog, "/mounts/opsdir") {
		t.Fatalf("read-only wrapper leaked rw mounts: %s", roLog)
	}
	// The ops job with its id binds exactly its own socket, at the fixed
	// in-namespace path the narrow client dials. AGY_OPS_JOBS_DIR points the
	// wrapper's existence check at the fixture dir: the production default
	// (/run/agy-ops/jobs) exists only inside the namespace the launcher
	// builds, which the fake bwrap here does not construct.
	opsJobLog, err := runWrapperForAccess(t, stage, root, "ops", "G",
		"AGY_WORKER_OPS_JOB_ID=j1", "AGY_OPS_JOBS_DIR="+filepath.Dir(jobSock))
	if err != nil {
		t.Fatalf("ops wrapper run with job id: %v", err)
	}
	if !strings.Contains(opsJobLog, "--bind "+jobSock+" /run/agy-ops/job.sock") {
		t.Fatalf("ops wrapper did not bind its own job socket: %s", opsJobLog)
	}
	// Without a socket that exists the bind is skipped: fail-safe, no
	// socket, agy-ops calls fail at connect.
	opsNoSockLog, err := runWrapperForAccess(t, stage, root, "ops", "G",
		"AGY_WORKER_OPS_JOB_ID=missing", "AGY_OPS_JOBS_DIR="+filepath.Dir(jobSock))
	if err != nil {
		t.Fatalf("ops wrapper run with unknown job id: %v", err)
	}
	if strings.Contains(opsNoSockLog, "/run/agy-ops/job.sock") {
		t.Fatalf("unknown job id bound a socket: %s", opsNoSockLog)
	}
}

// TestLauncherRefusesMountAboveCeiling and the host_path shape check are the
// launcher's negative controls for the mount contract: a row above the
// instance ceiling could never be served, and a host path outside the
// conservative character set could never be baked into the generated wrapper
// safely. Both refuse before staging.
func TestLauncherRefusesMountAboveCeiling(t *testing.T) {
	control, _, _ := runLauncherFixtureWithAccess(t, "copy", "workspace-write")
	root := filepath.Dir(control)
	if err := os.MkdirAll(filepath.Join(root, "opsdir"), 0o755); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name, mounts, wantErr string
	}{
		{"ops row over workspace-write ceiling", "opsdir:" + filepath.Join(root, "opsdir") + ":rw:ops", "exceeds the instance access ceiling"},
		{"glob metacharacter in host path", "docs:/tmp/g*lob:ro:read-only", "characters outside"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := launcherFixtureEnvWithMounts(root, "copy", "workspace-write", tc.mounts)
			for i, kv := range env {
				switch {
				case strings.HasPrefix(kv, "PI_CONTROL_DIR="):
					env[i] = "PI_CONTROL_DIR=" + filepath.Join(root, "control-neg")
				case strings.HasPrefix(kv, "PI_STATE_DIR="):
					env[i] = "PI_STATE_DIR=" + filepath.Join(root, "state-neg")
				}
			}
			cmd := exec.Command("sh", "launch-pi.sh")
			cmd.Dir = "."
			cmd.Env = env
			out, err := cmd.CombinedOutput()
			if err == nil || !strings.Contains(string(out), tc.wantErr) {
				t.Fatalf("mounts %q launch = %v, %s", tc.mounts, err, out)
			}
		})
	}
}

func TestLauncherLiveWorkspaceNegativeControls(t *testing.T) {
	control, _, _ := runLauncherFixtureWithAccess(t, "copy", "workspace-write")
	root := filepath.Dir(control)

	t.Run("hardlinked file", func(t *testing.T) {
		src := filepath.Join(root, "live-src")
		if err := os.MkdirAll(filepath.Join(src, ".git"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(src, ".git", "config"), []byte("[core]\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(src, ".agents"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(src, "file.txt"), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Link(filepath.Join(src, "file.txt"), filepath.Join(src, "alias.txt")); err != nil {
			t.Fatal(err)
		}
		served := filepath.Join(root, "live-served")
		if err := os.MkdirAll(filepath.Join(served, ".agents"), 0o755); err != nil {
			t.Fatal(err)
		}
		env := launcherFixtureEnvWithMounts(root, "live", "workspace-write", "")
		for i, kv := range env {
			if strings.HasPrefix(kv, "PI_SNAPSHOT_DIR="+filepath.Join(root, "served")) {
				env[i] = "PI_SNAPSHOT_DIR=" + filepath.Join(root, "live-served")
			}
			if strings.HasPrefix(kv, "PI_WORKSPACE_SRC="+filepath.Join(root, "source")) {
				env[i] = "PI_WORKSPACE_SRC=" + src
			}
			if strings.HasPrefix(kv, "PI_CONTROL_DIR="+filepath.Join(root, "control")) {
				env[i] = "PI_CONTROL_DIR=" + filepath.Join(root, "control-live")
			}
			if strings.HasPrefix(kv, "PI_STATE_DIR="+filepath.Join(root, "state")) {
				env[i] = "PI_STATE_DIR=" + filepath.Join(root, "state-live")
			}
			if strings.HasPrefix(kv, "AGY_MCP_OPS_ISSUED_FILE="+filepath.Join(root, "control", "interlock", "ops-issued")) {
				env[i] = "AGY_MCP_OPS_ISSUED_FILE=" + filepath.Join(root, "control-live", "interlock", "ops-issued")
			}
		}
		cmd := exec.Command("sh", "launch-pi.sh")
		cmd.Dir = "."
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(out), "multiply-linked") {
			t.Fatalf("live hard-link launcher = %v, %s", err, out)
		}
	})
}
