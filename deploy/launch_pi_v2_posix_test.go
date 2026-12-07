//go:build !windows

package deploy_test

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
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
	logPath := filepath.Join(root, "wrapper-bwrap.log")
	env := append(os.Environ(),
		"FAKE_STAGE="+stage, "FAKE_BWRAP_LOG="+logPath,
		"PATH="+filepath.Join(root, "bin")+":"+os.Getenv("PATH"),
		"PI_BWRAP="+filepath.Join(root, "bin", "bwrap"),
		"AGY_WORKER_ACCESS=workspace-write",
	)
	cmd := exec.Command(filepath.Join(stage, "bin", "agy-wrapped"), "-p", "test")
	cmd.Env = env
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("write wrapper: %v: %s", err, out)
	}
	log, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(log), "--bind /snapshot /workspace") {
		t.Fatalf("write wrapper did not select RW root: %s", log)
	}
	if !strings.Contains(string(log), "--ro-bind /stage/git-config /workspace/.git/config") {
		t.Fatalf("write wrapper lost the RO config overlay: %s", log)
	}
	cmd = exec.Command(filepath.Join(stage, "bin", "agy-wrapped"), "-p", "test")
	cmd.Env = append(env, "AGY_WORKER_ACCESS=invalid")
	if err := cmd.Run(); err == nil {
		t.Fatal("invalid access level was accepted")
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
	if !strings.Contains(string(wrapper), "--ro-bind "+docs+" /mounts/docs") {
		t.Fatalf("wrapper missing RO docs mount: %s", wrapper)
	}
	if !strings.Contains(string(wrapper), "--bind "+build+" /mounts/build") {
		t.Fatalf("wrapper missing RW build mount: %s", wrapper)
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
	_ = stage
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
