package manager

import (
	"os"
	"strings"
	"testing"

	"github.com/tphakala/agy-mcp/v2/internal/policy"
)

func TestDoctorWorkspacePolicyReportsContractWithoutSecrets(t *testing.T) {
	m := newManager(t, managerOpts{})
	m.cfg.Policy = policy.Policy{
		Profile: policy.ProfilePi, WorkspaceKind: policy.WorkspaceKindCopy,
		AccessCeiling: policy.AccessWorkspaceWrite, WorkspaceEpoch: "sha256:" + strings.Repeat("a", 64),
		ClientACL:             &policy.ClientACL{Callers: []policy.CallerACL{{CallerID: "secret-caller", TokenSHA256: strings.Repeat("b", 64)}}},
		WorkspaceMinFreeBytes: 1024, TrustedGitPath: "/usr/bin/git", OpsIssuedFile: "/state/ops-issued",
	}
	check := m.checkWorkspacePolicy()
	if check.Status != CheckPass || !strings.Contains(check.Detail, "callers=1") || !strings.Contains(check.Detail, "ceiling=workspace-write") {
		t.Fatalf("workspace check = %+v", check)
	}
	if strings.Contains(check.Detail, "secret-caller") || strings.Contains(check.Detail, strings.Repeat("b", 64)) {
		t.Fatal("workspace check leaked caller credentials")
	}
	m.cfg.Policy.OpsIssuedFile = ""
	if check := m.checkWorkspacePolicy(); check.Status != CheckFail {
		t.Fatalf("missing marker = %+v", check)
	}
}

func TestDoctorInterlockUsesFailClosedStatus(t *testing.T) {
	m := newManager(t, managerOpts{})
	if check := m.checkInterlock(); check.Status != CheckPass {
		t.Fatalf("unconfigured interlock = %+v", check)
	}
	m.cfg.Policy.OpsIssuedFile = t.TempDir() + "/issued"
	if check := m.checkInterlock(); check.Status != CheckPass {
		t.Fatalf("pristine interlock = %+v", check)
	}
	if err := os.WriteFile(m.cfg.Policy.OpsIssuedFile, []byte("true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if check := m.checkInterlock(); check.Status != CheckFail {
		t.Fatalf("issued/unreachable interlock = %+v", check)
	}
}
