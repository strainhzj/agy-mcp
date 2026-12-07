//go:build !windows

package deploy_test

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestW1GenerationRollbackAtEveryCheckpoint(t *testing.T) {
	for checkpoint := 1; checkpoint <= 6; checkpoint++ {
		t.Run(string(rune('0'+checkpoint)), func(t *testing.T) {
			repo := t.TempDir()
			root := filepath.Join(repo, "run", "pi-review")
			for _, dir := range []string{filepath.Join(root, "control"), filepath.Join(root, "state", "jobs", "j"), filepath.Join(root, "state", "jobs", "recovered", "terminal"), filepath.Join(repo, "run", "bin"), filepath.Join(repo, "deploy")} {
				if err := os.MkdirAll(dir, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			files := map[string]string{
				filepath.Join(root, "pi.env"):                                                 "PI_ACCESS_CEILING=workspace-write\n",
				filepath.Join(root, "control", "instance-id"):                                 "instance-a\n",
				filepath.Join(root, "control", "workspace-epoch"):                             "old-nonce\n",
				filepath.Join(root, "control", "token"):                                       "token\n",
				filepath.Join(root, "control", "project-manifest.json"):                       `{"access_ceiling":"workspace-write","workspace_epoch":"sha256:old"}` + "\n",
				filepath.Join(root, "state", "instance.json"):                                 `{"instance_id":"instance-a"}` + "\n",
				filepath.Join(root, "state", "jobs", "j", "exit_code"):                        "0\n",
				filepath.Join(root, "state", "jobs", "recovered", "audit.json"):               `{"audit_complete":true,"phases":["terminal_captured"]}` + "\n",
				filepath.Join(root, "state", "jobs", "recovered", "terminal", "receipt.json"): `{"ok":true}` + "\n",
				filepath.Join(root, "opsd.json"):                                              `{"instance_id":"instance-a"}` + "\n",
				filepath.Join(repo, "run", "bin", "agy-mcp"):                                  "#!/bin/sh\nexit 0\n",
				filepath.Join(repo, "deploy", "launch-pi.sh"):                                 "#!/bin/sh\nexit 0\n",
			}
			for path, body := range files {
				if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			bin := filepath.Join(repo, "fakebin")
			if err := os.MkdirAll(bin, 0o755); err != nil {
				t.Fatal(err)
			}
			writeExecutable(t, filepath.Join(bin, "systemctl"), "#!/bin/sh\n[ \"$1\" != is-active ]\n")
			writeExecutable(t, filepath.Join(bin, "curl"), "#!/bin/sh\nprintf 200\n")

			cmd := exec.Command("bash", "w1-generation.sh", "--fresh-state", "--fail-at", string(rune('0'+checkpoint)))
			cmd.Dir = "."
			cmd.Env = append(os.Environ(), "REPO="+repo, "W1_ROOT="+root, "PATH="+bin+":"+os.Getenv("PATH"))
			out, err := cmd.CombinedOutput()
			if err == nil || !strings.Contains(string(out), "ROLLBACK_DONE") {
				t.Fatalf("checkpoint %d did not roll back: %v\n%s", checkpoint, err, out)
			}
			for path, want := range files {
				got, err := os.ReadFile(path)
				if err != nil || string(got) != want {
					t.Fatalf("checkpoint %d changed %s: %q (%v), want %q", checkpoint, path, got, err, want)
				}
			}
		})
	}
}

func TestW1GenerationFreshAndDowngrade(t *testing.T) {
	for _, mode := range []string{"fresh", "downgrade"} {
		t.Run(mode, func(t *testing.T) {
			repo := t.TempDir()
			root := filepath.Join(repo, "run", "pi-review")
			for _, dir := range []string{filepath.Join(root, "control"), filepath.Join(root, "state", "jobs", "old"), filepath.Join(repo, "run", "bin"), filepath.Join(repo, "deploy")} {
				if err := os.MkdirAll(dir, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			for path, body := range map[string]string{
				filepath.Join(root, "pi.env"):                            "PI_ACCESS_CEILING=workspace-write\n",
				filepath.Join(root, "control", "instance-id"):            "instance-a\n",
				filepath.Join(root, "control", "workspace-epoch"):        "old-nonce\n",
				filepath.Join(root, "control", "token"):                  "token\n",
				filepath.Join(root, "control", "project-manifest.json"):  `{"access_ceiling":"workspace-write","workspace_epoch":"sha256:old"}` + "\n",
				filepath.Join(root, "state", "instance.json"):            `{"instance_id":"instance-a","workspace_epoch":"sha256:old"}` + "\n",
				filepath.Join(root, "state", "jobs", "old", "exit_code"): "0\n",
				filepath.Join(root, "opsd.json"):                         `{"instance_id":"instance-a"}` + "\n",
				filepath.Join(repo, "run", "bin", "agy-mcp"):             "#!/bin/sh\nexit 0\n",
				filepath.Join(repo, "deploy", "launch-pi.sh"):            "#!/bin/sh\nexit 0\n",
			} {
				if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			bin := filepath.Join(repo, "fakebin")
			if err := os.MkdirAll(bin, 0o755); err != nil {
				t.Fatal(err)
			}
			writeExecutable(t, filepath.Join(bin, "curl"), "#!/bin/sh\nprintf 200\n")
			writeExecutable(t, filepath.Join(bin, "systemctl"), `#!/bin/sh
if [ "$1" = is-active ]; then exit 1; fi
if [ "$1" = start ] && [ "$2" = "$W1_OPS_UNIT" ]; then
  python3 - "$W1_ROOT" <<'PYSOCK'
import socket, sys
s = socket.socket(socket.AF_UNIX)
s.bind(sys.argv[1] + "/opsd/ctl.sock")
s.close()
PYSOCK
fi
if [ "$1" = start ] && [ "$2" = "$W1_UNIT" ]; then
  python3 - "$W1_ROOT" <<'PYGEN'
import json, os, sys
root = sys.argv[1]
os.makedirs(root + "/state", exist_ok=True)
instance = open(root + "/control/instance-id").read().strip()
ceiling = "read-only"
for line in open(root + "/pi.env"):
    if line.startswith("PI_ACCESS_CEILING="):
        ceiling = line.strip().split("=", 1)[1]
epoch = "sha256:" + open(root + "/control/workspace-epoch").read().strip()
json.dump({"instance_id": instance, "workspace_epoch": epoch}, open(root + "/state/instance.json", "w"))
json.dump({"access_ceiling": ceiling, "workspace_epoch": epoch}, open(root + "/control/project-manifest.json", "w"))
PYGEN
fi
exit 0
`)
			flag := "--fresh-state"
			if mode == "downgrade" {
				flag = "--downgrade-to-readonly"
			}
			cmd := exec.Command("bash", "w1-generation.sh", flag)
			cmd.Dir = "."
			cmd.Env = append(os.Environ(), "REPO="+repo, "W1_ROOT="+root, "W1_UNIT=unit", "W1_OPS_UNIT=opsunit", "PATH="+bin+":"+os.Getenv("PATH"))
			out, err := cmd.CombinedOutput()
			if err != nil || !strings.Contains(string(out), "W1_GENERATION_READY") {
				t.Fatalf("%s generation: %v\n%s", mode, err, out)
			}
			manifestRaw, _ := os.ReadFile(filepath.Join(root, "control", "project-manifest.json"))
			var manifest struct {
				AccessCeiling  string `json:"access_ceiling"`
				WorkspaceEpoch string `json:"workspace_epoch"`
			}
			if err := json.Unmarshal(manifestRaw, &manifest); err != nil {
				t.Fatal(err)
			}
			wantCeiling := "workspace-write"
			if mode == "downgrade" {
				wantCeiling = "read-only"
			}
			if manifest.AccessCeiling != wantCeiling || !strings.HasPrefix(manifest.WorkspaceEpoch, "sha256:") || manifest.WorkspaceEpoch == "sha256:old" {
				t.Fatalf("%s manifest = %s", mode, manifestRaw)
			}
			if _, err := os.Stat(filepath.Join(root, "state", "jobs", "old")); !os.IsNotExist(err) {
				t.Fatalf("%s retained the old job in the new state", mode)
			}
		})
	}
}
