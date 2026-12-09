package main

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tphakala/agy-mcp/v2/internal/opsd"
)

func TestOpsdServerConfigCarriesMarkerAndPerJobChecker(t *testing.T) {
	cfg := opsd.FileConfig{InstanceID: "i", OpsIssuedMarker: "/control/interlock/ops-issued", DomainCgroup: "/sys/fs/cgroup/unit/jobs"}
	serverCfg := opsdServerConfig(cfg, []byte("secret"))
	if serverCfg.OpsIssuedMarker != cfg.OpsIssuedMarker {
		t.Fatal("ops-issued marker was dropped from the server config")
	}
	if serverCfg.JobDomainEmpty == nil || serverCfg.DomainEmpty == nil {
		t.Fatal("domain checkers were dropped from the server config")
	}
}

// opsCallFakeSystemd is the narrow-client test's executor: every admitted
// action reports a done job with the unit active, which classifies success.
type opsCallFakeSystemd struct{}

func (opsCallFakeSystemd) ExecuteSystemd(_ context.Context, action opsd.SystemdAction, _ opsd.Impact) (opsd.SystemdExecution, error) {
	return opsd.SystemdExecution{Result: opsd.JobResultDone, Unit: opsd.UnitInfo{Name: action.Unit, ActiveState: "active"}, QueueSubmitted: true, Evidence: "fake executor"}, nil
}

func TestOpsCallRejectsMalformedInvocations(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		want int
	}{
		{"missing action", []string{"--kind", "start", "--unit", "demo.service"}, 2},
		{"unknown action", []string{"--action", "reboot"}, 2},
		{"systemd without unit", []string{"--action", "systemd", "--kind", "start"}, 2},
		{"script without name", []string{"--action", "script"}, 2},
		{"positional garbage", []string{"--action", "systemd", "--kind", "start", "--unit", "demo.service", "extra"}, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if code := opsCallMain(tc.args, io.Discard, io.Discard); code != tc.want {
				t.Fatalf("opsCallMain %v = %d, want %d", tc.args, code, tc.want)
			}
		})
	}
}

// TestOpsCallEndToEnd drives the real server over its real per-job socket
// (the worker-side contract, minus the namespace): EnsureJob hands back the
// socket, the client with no job-id echo still gets a ticket bound to this
// job, a whitelisted unit executes to success, and a unit outside the
// deployment's allowlist refuses at issuance. Like every unix-socket test,
// it needs AGY_OPSD_TEST_SOCKETS=1 (the pi sandbox blocks socket(2)).
func TestOpsCallEndToEnd(t *testing.T) {
	if os.Getenv("AGY_OPSD_TEST_SOCKETS") != "1" {
		t.Skip("Unix socket tests require AGY_OPSD_TEST_SOCKETS=1 (the pi sandbox blocks socket(2))")
	}
	dir := t.TempDir()
	// The shared host tree carries default ACLs that land group-write on
	// fresh directories; the daemon refuses a non-private state parent.
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	secret := []byte(strings.Repeat("k", 32))
	cfg := opsd.Config{
		InstanceID: "instance-a", LedgerDir: filepath.Join(dir, "ledger"), Secret: secret,
		ControlSocket: filepath.Join(dir, "ctl.sock"), JobSocketDir: filepath.Join(dir, "jobs"),
		HistoryDir: filepath.Join(dir, "history"), OpsIssuedMarker: filepath.Join(dir, "ops-issued"),
		AccessCeiling: "ops", SystemdPath: "/usr/bin/systemctl", SystemdUnits: []string{"demo.service"},
		SystemdGraph:   opsd.StaticUnitGraph{"demo.service": {Name: "demo.service"}},
		Systemd:        opsCallFakeSystemd{},
		DomainEmpty:    func() (bool, error) { return true, nil },
		JobDomainEmpty: func(string) (bool, error) { return true, nil },
	}
	server, err := opsd.NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	ctx := t.Context()
	done := make(chan error, 1)
	go func() { done <- server.Start(ctx) }()
	t.Cleanup(func() {
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Error("server did not stop")
		}
	})
	ctl := opsd.NewClient(cfg.ControlSocket)
	for range 200 {
		if _, err := os.Stat(cfg.ControlSocket); err == nil {
			break
		}
		time.Sleep(time.Millisecond)
	}
	socket, err := ctl.EnsureJob(ctx, "job-1")
	if err != nil || socket == "" {
		t.Fatalf("EnsureJob = %q, %v", socket, err)
	}
	orig := opsCallSocket
	opsCallSocket = socket
	t.Cleanup(func() { opsCallSocket = orig })

	var out, errOut strings.Builder
	if code := opsCallMain([]string{"--action", "systemd", "--kind", "start", "--unit", "demo.service"}, &out, &errOut); code != 0 {
		t.Fatalf("ops-call demo.service = %d (out %s, err %s)", code, out.String(), errOut.String())
	}
	if !strings.Contains(out.String(), `"outcome":"success"`) {
		t.Fatalf("ops-call result = %s", out.String())
	}
	// A unit outside the deployment allowlist refuses at issuance: exit 1,
	// the refusal names the allowlist, and the ledger carries the evidence.
	out.Reset()
	errOut.Reset()
	if code := opsCallMain([]string{"--action", "systemd", "--kind", "stop", "--unit", "ssh.service"}, &out, &errOut); code != 1 {
		t.Fatalf("ops-call ssh.service = %d (err %s)", code, errOut.String())
	}
	if !strings.Contains(errOut.String(), "allowlist") {
		t.Fatalf("refusal = %s", errOut.String())
	}
	status, err := ctl.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(status.Unresolved) != 0 {
		t.Fatalf("refusal left unresolved actions: %v", status.Unresolved)
	}
}
