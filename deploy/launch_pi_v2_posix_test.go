//go:build !windows

package deploy_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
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
