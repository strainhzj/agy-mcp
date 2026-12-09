//go:build linux || darwin

package opsd

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Allowlist tests for the systemd execution domain (G4, plan 方案 A): the
// deployment's unit list is the authority boundary under worker self-service
// issuance, so it must be explicit at the server level and enforced at both
// ticket issuance and execution. No sockets involved: the gateway drives the
// ledger directly, like the fake-systemd W3 tests.

// testGateway builds a ledger + gateway pair over a temp dir. The units arg
// is the deployment allowlist under test; the executor is returned so tests
// can assert it was never called for refused actions.
func testGateway(t *testing.T, units []string) (*Gateway, *Ledger, *countingSystemd) {
	t.Helper()
	ledger, _, _ := testLedger(t)
	if err := ledger.EnsureJob("job-a"); err != nil {
		t.Fatal(err)
	}
	executor := &countingSystemd{result: SystemdExecution{
		Result: JobResultDone, Unit: UnitInfo{Name: "a.service", ActiveState: "active"},
		QueueSubmitted: true, Evidence: "fake executor",
	}}
	gateway, err := NewGateway(ledger, StaticUnitGraph{"a.service": {Name: "a.service"}}, executor, nil, units)
	if err != nil {
		t.Fatal(err)
	}
	return gateway, ledger, executor
}

func TestGatewayRefusesUnitOutsideAllowlist(t *testing.T) {
	gateway, ledger, executor := testGateway(t, []string{"a.service"})
	// Issuance refuses first: no ticket, no spent one-time state.
	if _, err := gateway.IssueSystemdTicket("job-a", SystemdAction{Kind: ActionStop, Unit: "ssh.service"}, time.Minute); !errors.Is(err, ErrActionRejected) || !strings.Contains(err.Error(), "allowlist") {
		t.Fatalf("issue outside allowlist = %v, want an allowlist refusal", err)
	}
	// Execution refuses too (a ticket that bypassed the issuer, as a foreign
	// build could mint): the refusal is recorded and the executor is untouched.
	action := SystemdAction{Kind: ActionStop, Unit: "ssh.service"}
	ticket, err := gateway.Ledger().IssueTicket("job-a", action.Canonical(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	result, err := gateway.ExecuteSystemd(t.Context(), "job-a", ticket, action)
	if err == nil || result.Outcome != OutcomeRejected {
		t.Fatalf("execute outside allowlist = %+v, %v", result, err)
	}
	if executor.calls != 0 {
		t.Fatal("executor ran for a unit outside the allowlist")
	}
	if len(ledger.actions) != 1 {
		t.Fatalf("allowlist refusal was not recorded: %#v", ledger.actions)
	}
	// The allowlisted unit still works end to end.
	action = SystemdAction{Kind: ActionStart, Unit: "a.service"}
	ticket, err = gateway.IssueSystemdTicket("job-a", action, time.Minute)
	if err != nil {
		t.Fatalf("issue inside allowlist: %v", err)
	}
	if result, err := gateway.ExecuteSystemd(t.Context(), "job-a", ticket, action); err != nil || result.Outcome != OutcomeSuccess {
		t.Fatalf("execute inside allowlist = %+v, %v", result, err)
	}
}

func TestGatewayEmptyAllowlistRefusesEverything(t *testing.T) {
	gateway, _, _ := testGateway(t, nil)
	if _, err := gateway.IssueSystemdTicket("job-a", SystemdAction{Kind: ActionStart, Unit: "a.service"}, time.Minute); !errors.Is(err, ErrActionRejected) {
		t.Fatalf("empty allowlist issue = %v, want ErrActionRejected", err)
	}
}

func TestNewServerRequiresAllowlistForSystemdDomain(t *testing.T) {
	// One private root for everything: the server validates that the socket
	// and state parents are owner-only.
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	base := Config{
		InstanceID: "instance-a", LedgerDir: filepath.Join(dir, "ledger"),
		Secret: []byte(strings.Repeat("k", 32)), ControlSocket: filepath.Join(dir, "opsd", "ctl.sock"),
		JobSocketDir: filepath.Join(dir, "jobs"), HistoryDir: filepath.Join(dir, "history"),
		OpsIssuedMarker: filepath.Join(dir, "ops-issued"),
		AccessCeiling:   "ops",
		SystemdPath:     "/usr/bin/systemctl",
		DomainEmpty:     func() (bool, error) { return true, nil }, JobDomainEmpty: func(string) (bool, error) { return true, nil },
	}
	if _, err := NewServer(base); err == nil || !strings.Contains(err.Error(), "allowlist") {
		t.Fatalf("systemd domain without allowlist = %v, want a refusal", err)
	}
	base.SystemdUnits = []string{"demo.service"}
	if _, err := NewServer(base); err != nil {
		t.Fatalf("systemd domain with allowlist = %v", err)
	}
}

func TestLoadFileConfigValidatesUnitAllowlist(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(dir, "secret")
	if err := os.WriteFile(secret, []byte(strings.Repeat("x", 32)), 0o600); err != nil {
		t.Fatal(err)
	}
	body := `{"instance_id":"i","ledger_dir":"` + filepath.Join(dir, "ledger") + `","secret_file":"` + secret + `","control_socket":"` + filepath.Join(dir, "ctl.sock") + `","job_socket_dir":"` + filepath.Join(dir, "jobs") + `","history_dir":"` + filepath.Join(dir, "history") + `","domain_cgroup":"` + dir + `","ops_issued_marker":"` + filepath.Join(dir, "ops-issued") + `"`
	path := filepath.Join(dir, "opsd.json")
	write := func(s string) FileConfig {
		t.Helper()
		if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := LoadFileConfig(path)
		if err != nil {
			t.Fatalf("config %s: %v", s, err)
		}
		return cfg
	}
	writeErr := func(s, want string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadFileConfig(path); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("config %s = %v, want %q", s, err, want)
		}
	}
	// A valid allowlist parses.
	cfg := write(body + `,"systemd_path":"/usr/bin/systemctl","systemd_units":["demo.service","web@1.service"]}`)
	if len(cfg.SystemdUnits) != 2 || cfg.SystemdUnits[0] != "demo.service" {
		t.Fatalf("units = %v", cfg.SystemdUnits)
	}
	// Units without an executor are contradictory.
	writeErr(body+`,"systemd_units":["demo.service"]}`, "requires systemd_path")
	// The control plane's and the gateway's own units are never allowed.
	for _, unit := range []string{"agy-mcp-pi@pi-review.service", "agy-opsd@pi-review.service", "agy-mcp.service"} {
		writeErr(body+`,"systemd_path":"/usr/bin/systemctl","systemd_units":["demo.service","`+unit+`"]}`, "forbidden prefix")
	}
	// Malformed unit names and duplicates refuse.
	writeErr(body+`,"systemd_path":"/usr/bin/systemctl","systemd_units":["demo service"]}`, "not a valid unit name")
	writeErr(body+`,"systemd_path":"/usr/bin/systemctl","systemd_units":["demo.service","demo.service"]}`, "duplicated")
}
