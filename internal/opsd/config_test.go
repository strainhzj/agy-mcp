//go:build linux || darwin

package opsd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadFileConfigStrictAndSecretPermissions(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(dir, "secret")
	if err := os.WriteFile(secret, []byte(strings.Repeat("x", 32)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	body := `{"instance_id":"i","ledger_dir":"` + filepath.Join(dir, "ledger") + `","secret_file":"` + secret + `","control_socket":"` + filepath.Join(dir, "ctl.sock") + `","job_socket_dir":"` + filepath.Join(dir, "jobs") + `","history_dir":"` + filepath.Join(dir, "history") + `","domain_cgroup":"` + dir + `","ops_issued_marker":"` + filepath.Join(dir, "ops-issued") + `"}`
	path := filepath.Join(dir, "opsd.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFileConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	got, err := cfg.Secret()
	if err != nil || len(got) != 32 {
		t.Fatalf("secret = %d bytes (%v)", len(got), err)
	}
	for _, bad := range []string{
		strings.Replace(body, `"instance_id":"i"`, `"instance_id":"i","instance_id":"j"`, 1),
		strings.Replace(body, `"domain_cgroup"`, `"foreign"`, 1),
		body + `{}`,
	} {
		if err := os.WriteFile(path, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadFileConfig(path); err == nil {
			t.Fatalf("invalid config accepted: %s", bad)
		}
	}
	if err := os.Chmod(secret, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFileConfig(path); err == nil || !strings.Contains(err.Error(), "owner-only") {
		t.Fatalf("loose secret permissions = %v", err)
	}
}
