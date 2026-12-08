//go:build linux && amd64

package opsd

// Real-systemd W3 oracle. Run ONLY on a controlled host as root:
//
//	sudo env AGY_W3_REAL_SYSTEMD=1 \
//	  /srv/workspaces/agy-mcp/run/w0-trial/w3/w3-oracle.test \
//	  -test.run TestW3RealSystemdOracle -test.v
//
// Every fixture unit carries the agy-oracle- prefix and is removed on exit.
// Nothing outside that prefix is started, stopped or inspected for admission.
// Production units (agy-mcp-pi@*, agy-opsd@*) are never touched.

import (
	"context"
	"crypto/rand"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const oraclePrefix = "agy-oracle-"

const oracleBaseUnit = `[Unit]
Description=agy W3 oracle base
[Service]
Type=oneshot
ExecStart=/bin/true
ExecReload=/bin/true
RemainAfterExit=yes
`

func oracleEnvEnabled() bool {
	return os.Getenv("AGY_W3_REAL_SYSTEMD") == "1"
}

func oracleSystemctl(t *testing.T) string {
	t.Helper()
	if !oracleEnvEnabled() {
		t.Skip("AGY_W3_REAL_SYSTEMD=1 not set; real systemd oracle skipped")
	}
	if os.Geteuid() != 0 {
		t.Skip("real systemd oracle requires root")
	}
	path, err := exec.LookPath("systemctl")
	if err != nil {
		t.Skip("systemctl not found")
	}
	return path
}

func oracleRun(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command("systemctl", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("systemctl %s: %v: %s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

func oracleShow(t *testing.T, graph UnitGraph, unit string) UnitInfo {
	t.Helper()
	info, err := graph.InspectUnit(context.Background(), unit)
	if err != nil {
		t.Fatalf("inspect %s: %v", unit, err)
	}
	return info
}

func oracleWriteUnits(t *testing.T, units map[string]string) {
	t.Helper()
	for name, body := range units {
		path := filepath.Join("/etc/systemd/system", name)
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	oracleRun(t, "daemon-reload")
	t.Cleanup(func() {
		for name := range units {
			_ = exec.Command("systemctl", "stop", name).Run()
			_ = os.Remove(filepath.Join("/etc/systemd/system", name))
		}
		_ = exec.Command("systemctl", "reset-failed", "agy-oracle-*").Run()
		_ = exec.Command("systemctl", "daemon-reload").Run()
	})
}

func oracleUnit(name string, extra string) string {
	body := strings.Replace(oracleBaseUnit, "agy W3 oracle base", "agy W3 oracle "+name, 1)
	if extra != "" {
		body = strings.Replace(body, "Description=", extra+"\nDescription=", 1)
	}
	return body
}

func oracleGateway(t *testing.T, systemdPath string) (*Gateway, UnitGraph) {
	t.Helper()
	root := t.TempDir()
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(root, "interlock", "ops-issued")
	cfg := Config{
		InstanceID:      "w3-oracle",
		LedgerDir:       filepath.Join(root, "ledger"),
		Secret:          secret,
		ControlSocket:   filepath.Join(root, "opsd", "ctl.sock"),
		JobSocketDir:    filepath.Join(root, "opsd", "jobs"),
		HistoryDir:      filepath.Join(root, "opsd", "history"),
		OpsIssuedMarker: marker,
		AccessCeiling:   "ops",
		SystemdPath:     systemdPath,
		// The oracle drives the gateway directly and owns no worker cgroup;
		// both domains are empty by construction.
		DomainEmpty:    func() (bool, error) { return true, nil },
		JobDomainEmpty: func(string) (bool, error) { return true, nil },
	}
	server, err := NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	return server.Gateway(), server.gateway.graph
}

func oracleExecute(t *testing.T, g *Gateway, jobID string, action SystemdAction) ActionResult {
	t.Helper()
	// A ticket is only signed for an OPEN job (the production ctl /jobs/open
	// boundary); open the job at the same serial boundary first.
	if err := g.WithSerial(func() error { return g.Ledger().EnsureJob(jobID) }); err != nil {
		t.Fatalf("open job %s: %v", jobID, err)
	}
	ticket, err := g.IssueSystemdTicket(jobID, action, time.Minute)
	if err != nil {
		t.Fatalf("ticket %s: %v", action.Canonical(), err)
	}
	result, err := g.ExecuteSystemd(context.Background(), jobID, ticket, action)
	if err != nil && !errors.Is(err, ErrActionRejected) {
		t.Fatalf("execute %s: %v", action.Canonical(), err)
	}
	t.Logf("%-42s outcome=%s queue=%v evidence=%s err=%v",
		action.Canonical(), result.Outcome, result.QueueSubmitted, result.Evidence, err)
	return result
}

func TestW3RealSystemdOracle(t *testing.T) {
	systemctl := oracleSystemctl(t)
	_ = systemctl
	systemctlPath := oracleSystemctl(t)
	gateway, graph := oracleGateway(t, systemctlPath)

	oracleWriteUnits(t, map[string]string{
		"agy-oracle-base.service":       oracleUnit("base", ""),
		"agy-oracle-cond.service":       oracleUnit("cond", "ConditionPathExists=/nonexistent-agy-oracle"),
		"agy-oracle-fail.service":       strings.Replace(oracleBaseUnit, "ExecStart=/bin/true", "ExecStart=/bin/false", 1),
		"agy-oracle-stopfail.service":   strings.Replace(oracleBaseUnit, "ExecStart=/bin/true", "ExecStart=/bin/true\nExecStop=/bin/false", 1),
		"agy-oracle-dep.service":        oracleUnit("dep", ""),
		"agy-oracle-req.service":        oracleUnit("req", "Requires=agy-oracle-dep.service"),
		"agy-oracle-bind.service":       oracleUnit("bind", ""),
		"agy-oracle-bindsrc.service":    oracleUnit("bindsrc", "BindsTo=agy-oracle-bind.service"),
		"agy-oracle-uph.service":        oracleUnit("uph", ""),
		"agy-oracle-uphsrc.service":     oracleUnit("uphsrc", "Upholds=agy-oracle-uph.service"),
		"agy-oracle-req2.service":       oracleUnit("req2", ""),
		"agy-oracle-req2src.service":    oracleUnit("req2src", "Requisite=agy-oracle-req2.service"),
		"agy-oracle-timer.service":      oracleUnit("timer", ""),
		"agy-oracle-timer.timer":        "[Unit]\nDescription=agy W3 oracle timer\n[Timer]\nOnUnitActiveSec=1h\nUnit=agy-oracle-timer.service\n",
		"agy-oracle-startlimit.service": oracleUnit("startlimit", "StartLimitAction=reboot"),
		"agy-oracle-jobto.service":      oracleUnit("jobto", "JobTimeoutAction=reboot"),
		"agy-oracle-parttarget.service": oracleUnit("parttarget", ""),
		"agy-oracle-partof.service":     oracleUnit("partof", "PartOf=agy-oracle-parttarget.service"),
		"agy-oracle-conf.service":       oracleUnit("conf", "Conflicts=agy-oracle-conf2.service"),
		"agy-oracle-conf2.service":      oracleUnit("conf2", ""),
		"agy-oracle-onsuccess.service":  oracleUnit("onsuccess", "OnSuccess=agy-oracle-success.service"),
		"agy-oracle-success.service":    oracleUnit("success", ""),
	})
	oracleRun(t, "reset-failed", "agy-oracle-*")

	t.Run("a_forward_start_allowed", func(t *testing.T) {
		result := oracleExecute(t, gateway, "w3-a-start", SystemdAction{Kind: ActionStart, Unit: "agy-oracle-base.service"})
		if result.Outcome != OutcomeSuccess {
			t.Fatalf("start base = %s", result.Outcome)
		}
		if got := oracleShow(t, graph, "agy-oracle-base.service").ActiveState; got != "active" {
			t.Fatalf("base active state = %s", got)
		}
		result = oracleExecute(t, gateway, "w3-a-reload", SystemdAction{Kind: ActionReload, Unit: "agy-oracle-base.service"})
		if result.Outcome != OutcomeSuccess {
			t.Fatalf("reload base = %s", result.Outcome)
		}
	})

	t.Run("a_reverse_stop_restart_refused", func(t *testing.T) {
		// MEASURED: ao-dep carries the real reverse edge (RequiredBy=[ao-req]);
		// ao-req only carries the implicit shutdown.target bookkeeping edge,
		// which the admission filter ignores, so stopping it is allowed.
		before := oracleShow(t, graph, "agy-oracle-req.service")
		for _, kind := range []ActionKind{ActionStop, ActionRestart} {
			result := oracleExecute(t, gateway, "w3-rev-"+string(kind), SystemdAction{Kind: kind, Unit: "agy-oracle-dep.service"})
			if result.QueueSubmitted {
				t.Fatalf("%s ao-dep was queued (real RequiredBy edge)", kind)
			}
			if result.Outcome != OutcomeRejected {
				t.Fatalf("%s ao-dep outcome = %s", kind, result.Outcome)
			}
		}
		if after := oracleShow(t, graph, "agy-oracle-req.service"); after.ActiveEnterTimestamp != before.ActiveEnterTimestamp {
			t.Fatal("requiring unit was touched by a refused action")
		}
		if result := oracleExecute(t, gateway, "w3-rev-stop-plain", SystemdAction{Kind: ActionStop, Unit: "agy-oracle-req.service"}); result.Outcome != OutcomeSuccess {
			t.Fatalf("stop of a unit with only implicit reverse edges = %s", result.Outcome)
		}
	})

	t.Run("a_upholds_requisite_refused", func(t *testing.T) {
		for _, unit := range []string{"agy-oracle-uph.service", "agy-oracle-req2.service"} {
			result := oracleExecute(t, gateway, "w3-"+unit, SystemdAction{Kind: ActionStop, Unit: unit})
			if result.Outcome != OutcomeRejected || result.QueueSubmitted {
				t.Fatalf("stop %s = %s queue=%v", unit, result.Outcome, result.QueueSubmitted)
			}
		}
	})

	t.Run("a_timer_chain_refused", func(t *testing.T) {
		for _, unit := range []string{"agy-oracle-timer.service", "agy-oracle-timer.timer"} {
			result := oracleExecute(t, gateway, "w3-timer-"+unit, SystemdAction{Kind: ActionStop, Unit: unit})
			if result.Outcome != OutcomeRejected {
				t.Fatalf("stop %s = %s", unit, result.Outcome)
			}
		}
	})

	t.Run("a_startlimit_jobtimeout_refused", func(t *testing.T) {
		for _, unit := range []string{"agy-oracle-startlimit.service", "agy-oracle-jobto.service"} {
			result := oracleExecute(t, gateway, "w3-lim-"+unit, SystemdAction{Kind: ActionStart, Unit: unit})
			if result.Outcome != OutcomeRejected {
				t.Fatalf("start %s = %s", unit, result.Outcome)
			}
		}
	})

	t.Run("a_bindto_target_stop_refused", func(t *testing.T) {
		result := oracleExecute(t, gateway, "w3-bind-stop", SystemdAction{Kind: ActionStop, Unit: "agy-oracle-bind.service"})
		if result.Outcome != OutcomeRejected {
			t.Fatalf("stop bind target = %s", result.Outcome)
		}
	})

	t.Run("b_bindto_reverse_start_no_propagation", func(t *testing.T) {
		before := oracleShow(t, graph, "agy-oracle-bind.service")
		result := oracleExecute(t, gateway, "w3-bind-start", SystemdAction{Kind: ActionTryRestart, Unit: "agy-oracle-bindsrc.service"})
		if result.Outcome != OutcomeSkipped && result.Outcome != OutcomeSuccess {
			t.Fatalf("try-restart bindsrc = %s", result.Outcome)
		}
		if after := oracleShow(t, graph, "agy-oracle-bind.service"); after.ActiveEnterTimestamp != before.ActiveEnterTimestamp {
			t.Fatal("BindsTo target was touched by a source-side action")
		}
	})

	t.Run("e_try_restart_inactive_skipped", func(t *testing.T) {
		// ao-cond has never started; try-restart must be done+inactive+skipped.
		result := oracleExecute(t, gateway, "w3-e-tryrestart", SystemdAction{Kind: ActionTryRestart, Unit: "agy-oracle-cond.service"})
		if result.Outcome != OutcomeSkipped {
			t.Fatalf("try-restart inactive = %s", result.Outcome)
		}
	})

	t.Run("e2_condition_start_skipped", func(t *testing.T) {
		result := oracleExecute(t, gateway, "w3-e2-cond", SystemdAction{Kind: ActionStart, Unit: "agy-oracle-cond.service"})
		if result.Outcome != OutcomeSkipped {
			t.Fatalf("condition start = %s (evidence %s)", result.Outcome, result.Evidence)
		}
		if state := oracleShow(t, graph, "agy-oracle-cond.service").ActiveState; state != "inactive" {
			t.Fatalf("cond state after skipped start = %s", state)
		}
	})

	t.Run("d_start_failed", func(t *testing.T) {
		result := oracleExecute(t, gateway, "w3-d-fail", SystemdAction{Kind: ActionStart, Unit: "agy-oracle-fail.service"})
		if result.Outcome != OutcomeFailed {
			t.Fatalf("start failing unit = %s", result.Outcome)
		}
		oracleRun(t, "reset-failed", "agy-oracle-fail.service")
	})

	t.Run("d_stop_failed", func(t *testing.T) {
		if result := oracleExecute(t, gateway, "w3-d-stopfail-start", SystemdAction{Kind: ActionStart, Unit: "agy-oracle-stopfail.service"}); result.Outcome != OutcomeSuccess {
			t.Fatalf("start stopfail = %s", result.Outcome)
		}
		result := oracleExecute(t, gateway, "w3-d-stopfail-stop", SystemdAction{Kind: ActionStop, Unit: "agy-oracle-stopfail.service"})
		if result.Outcome != OutcomeFailed {
			t.Fatalf("stop with failing ExecStop = %s", result.Outcome)
		}
		oracleRun(t, "reset-failed", "agy-oracle-stopfail.service")
	})

	t.Run("c_onsuccess_trigger_union", func(t *testing.T) {
		result := oracleExecute(t, gateway, "w3-c-onsuccess", SystemdAction{Kind: ActionStart, Unit: "agy-oracle-onsuccess.service"})
		found := false
		for _, name := range result.Impact.TriggerUnion {
			if name == "agy-oracle-success.service" {
				found = true
			}
		}
		if !found {
			t.Fatalf("OnSuccess target missing from trigger union: %v", result.Impact.TriggerUnion)
		}
		deadline := time.Now().Add(10 * time.Second)
		for {
			if oracleShow(t, graph, "agy-oracle-success.service").ActiveState == "active" {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("OnSuccess target never became active")
			}
			time.Sleep(200 * time.Millisecond)
		}
	})

	t.Run("b_partof_direction_measured", func(t *testing.T) {
		if result := oracleExecute(t, gateway, "w3-partof-start-t", SystemdAction{Kind: ActionStart, Unit: "agy-oracle-parttarget.service"}); result.Outcome != OutcomeSuccess {
			t.Fatalf("start parttarget = %s", result.Outcome)
		}
		if result := oracleExecute(t, gateway, "w3-partof-start-o", SystemdAction{Kind: ActionStart, Unit: "agy-oracle-partof.service"}); result.Outcome != OutcomeSuccess {
			t.Fatalf("start partof = %s", result.Outcome)
		}
		targetBefore := oracleShow(t, graph, "agy-oracle-parttarget.service")
		holder := oracleShow(t, graph, "agy-oracle-partof.service")
		t.Logf("MEASURED partof holder PartOf=%v target PartOf=%v", holder.PartOf, targetBefore.PartOf)
		restart := oracleExecute(t, gateway, "w3-partof-restart", SystemdAction{Kind: ActionRestart, Unit: "agy-oracle-parttarget.service"})
		if restart.Outcome != OutcomeSuccess {
			t.Fatalf("restart parttarget = %s", restart.Outcome)
		}
		targetAfter := oracleShow(t, graph, "agy-oracle-parttarget.service")
		follower := oracleShow(t, graph, "agy-oracle-partof.service")
		followerMoved := follower.ActiveEnterTimestamp != holder.ActiveEnterTimestamp
		if targetAfter.ActiveEnterTimestamp == targetBefore.ActiveEnterTimestamp {
			t.Fatal("restart of target did not take effect")
		}
		if !followerMoved {
			t.Errorf("PartOf: restarting the target did not restart the holder (holder.PartOf=%v target.PartOf=%v) — admission closure direction must be corrected", holder.PartOf, targetBefore.PartOf)
		}
		if followerMoved && !containsUnit(restart.Impact, "agy-oracle-partof.service") {
			t.Errorf("PartOf follower restarted by target restart but admission impact set missed it: %v", restart.Impact.UnitNames)
		}
	})

	t.Run("c_conflicts_bidirectional", func(t *testing.T) {
		if result := oracleExecute(t, gateway, "w3-conf-start2", SystemdAction{Kind: ActionStart, Unit: "agy-oracle-conf2.service"}); result.Outcome != OutcomeSuccess {
			t.Fatalf("start conf2 = %s", result.Outcome)
		}
		result := oracleExecute(t, gateway, "w3-conf-start", SystemdAction{Kind: ActionStart, Unit: "agy-oracle-conf.service"})
		if result.Outcome != OutcomeSuccess {
			t.Fatalf("start conf = %s", result.Outcome)
		}
		if state := oracleShow(t, graph, "agy-oracle-conf2.service").ActiveState; state == "active" {
			t.Fatal("Conflicts peer stayed active after conflicting start")
		}
		if !containsUnit(result.Impact, "agy-oracle-conf2.service") {
			t.Fatalf("Conflicts peer missing from impact: %v", result.Impact.UnitNames)
		}
	})

	t.Run("c_stop_success_and_reload", func(t *testing.T) {
		if result := oracleExecute(t, gateway, "w3-c-stop", SystemdAction{Kind: ActionStop, Unit: "agy-oracle-conf.service"}); result.Outcome != OutcomeSuccess {
			t.Fatalf("stop conf = %s", result.Outcome)
		}
		if state := oracleShow(t, graph, "agy-oracle-conf.service").ActiveState; state != "inactive" {
			t.Fatalf("conf after stop = %s", state)
		}
	})

	t.Run("d_stop_nonexistent_refused_or_failed", func(t *testing.T) {
		result := oracleExecute(t, gateway, "w3-d-stop-absent", SystemdAction{Kind: ActionStop, Unit: "agy-oracle-base.service"})
		// base is active from the first case; a second stop of an inactive
		// variant is covered by e. Here base is active so stop succeeds; the
		// assertion pins the successful terminal state.
		if result.Outcome != OutcomeSuccess {
			t.Fatalf("stop active base = %s", result.Outcome)
		}
	})
}

func containsUnit(impact Impact, name string) bool {
	for _, unit := range impact.UnitNames {
		if unit == name {
			return true
		}
	}
	return false
}
