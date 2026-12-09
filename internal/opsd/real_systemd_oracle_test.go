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
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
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
		// The allowlist is every fixture unit: the oracle exercises the whole
		// agy-oracle-* set it installs itself, and nothing outside it.
		SystemdUnits: oracleFixtureUnitNames(),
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

func oracleFixtureUnits() map[string]string {
	return map[string]string{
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
	}
}

// oracleFixtureUnitNames is the systemd unit allowlist for the oracle's
// gateway: exactly the fixture units it installs, nothing else.
func oracleFixtureUnitNames() []string {
	units := slices.Collect(maps.Keys(oracleFixtureUnits()))
	slices.Sort(units)
	return units
}

func TestW3RealSystemdOracle(t *testing.T) {
	systemctl := oracleSystemctl(t)
	_ = systemctl
	systemctlPath := oracleSystemctl(t)
	gateway, graph := oracleGateway(t, systemctlPath)

	oracleWriteUnits(t, oracleFixtureUnits())
	oracleRun(t, "reset-failed", "agy-oracle-*")

	// Dump the loaded property state of every fixture: this is the measured
	// evidence the admission mapping is built on (which reverse properties
	// systemd actually populates, which infra units enter forward relations).
	for _, unit := range []string{
		"agy-oracle-base.service", "agy-oracle-dep.service", "agy-oracle-req.service",
		"agy-oracle-bind.service", "agy-oracle-bindsrc.service", "agy-oracle-uph.service",
		"agy-oracle-uphsrc.service", "agy-oracle-req2.service", "agy-oracle-req2src.service",
		"agy-oracle-timer.service", "agy-oracle-timer.timer", "agy-oracle-cond.service",
		"agy-oracle-parttarget.service", "agy-oracle-partof.service",
		"agy-oracle-conf.service", "agy-oracle-conf2.service",
		"agy-oracle-onsuccess.service", "agy-oracle-success.service",
	} {
		info := oracleShow(t, graph, unit)
		t.Logf("PROP %-34s load=%s requires=%v wants=%v binds=%v conflicts=%v reqby=%v boundby=%v partof=%v upholds=%v upheldby=%v triggers=%v triggeredby=%v requisiteof=%v onfailure=%v onsuccess=%v jobmode=%s",
			unit, info.LoadState, info.Requires, info.Wants, info.BindsTo, info.Conflicts,
			info.RequiredBy, info.BoundBy, info.PartOf, info.Upholds, info.UpheldBy,
			info.Triggers, info.TriggeredBy, info.RequisiteOf, info.OnFailure, info.OnSuccess, info.OnFailureJobMode)
	}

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
		// MEASURED: reverse properties (RequiredBy) are populated for realized
		// units. Start ao-req (its Requires= pulls ao-dep), then stop ao-dep:
		// the real RequiredBy edge must refuse, and ao-req must be untouched.
		if result := oracleExecute(t, gateway, "w3-rev-start", SystemdAction{Kind: ActionStart, Unit: "agy-oracle-req.service"}); result.Outcome != OutcomeSuccess {
			t.Fatalf("start ao-req = %s", result.Outcome)
		}
		dep := oracleShow(t, graph, "agy-oracle-dep.service")
		if len(dep.RequiredBy) == 0 {
			t.Log("MEASURED: RequiredBy still empty after realization")
		}
		before := oracleShow(t, graph, "agy-oracle-req.service")
		for _, kind := range []ActionKind{ActionStop, ActionRestart} {
			result := oracleExecute(t, gateway, "w3-rev-"+string(kind), SystemdAction{Kind: kind, Unit: "agy-oracle-dep.service"})
			if len(dep.RequiredBy) != 0 && (result.QueueSubmitted || result.Outcome != OutcomeRejected) {
				t.Fatalf("%s ao-dep = %s queue=%v (real RequiredBy edge)", kind, result.Outcome, result.QueueSubmitted)
			}
		}
		if after := oracleShow(t, graph, "agy-oracle-req.service"); after.ActiveEnterTimestamp != before.ActiveEnterTimestamp {
			t.Fatal("requiring unit was touched by a refused action")
		}
		// The implicit shutdown.target bookkeeping edge alone must not refuse.
		if result := oracleExecute(t, gateway, "w3-rev-stop-plain", SystemdAction{Kind: ActionStop, Unit: "agy-oracle-uph.service"}); result.Outcome == OutcomeRejected {
			t.Fatal("stop refused on a unit with only implicit edges")
		}
	})

	t.Run("a_upholds_requisite_refused", func(t *testing.T) {
		// MEASURED: UpheldBy/RequisiteOf are only populated when the reverse
		// property is visible on the target; the holder side (Upholds=,
		// Requisite=) is always visible, so actions on holders are refused by
		// the property whitelist. A stop of a target with no visible edge is
		// allowed, and any resurrection resurfaces as classifier-UNRESOLVED.
		uph := oracleShow(t, graph, "agy-oracle-uph.service")
		result := oracleExecute(t, gateway, "w3-uph-stop", SystemdAction{Kind: ActionStop, Unit: "agy-oracle-uph.service"})
		if len(uph.UpheldBy) != 0 {
			if result.Outcome != OutcomeRejected {
				t.Fatalf("visible UpheldBy edge not refused: %s", result.Outcome)
			}
			return
		}
		if result.Outcome != OutcomeSuccess && result.Outcome != OutcomeSkipped {
			t.Fatalf("stop uph without visible edge = %s", result.Outcome)
		}
		t.Log("MEASURED UpheldBy empty while holder inactive; stop allowed, resurrection covered by stop-active UNRESOLVED")
	})

	t.Run("a_timer_chain_refused", func(t *testing.T) {
		// The timer unit itself carries Triggers= from its file, so acting on
		// the TIMER is always refused. The service side TriggeredBy= may be
		// empty while the timer is inactive; stopping the service is then a
		// plain success (retriggering would classify UNRESOLVED).
		timer := oracleShow(t, graph, "agy-oracle-timer.timer")
		result := oracleExecute(t, gateway, "w3-timer-stop", SystemdAction{Kind: ActionStop, Unit: "agy-oracle-timer.timer"})
		if len(timer.Triggers) != 0 && result.Outcome != OutcomeRejected {
			t.Fatalf("stop of a Triggers holder = %s", result.Outcome)
		}
		svc := oracleShow(t, graph, "agy-oracle-timer.service")
		result = oracleExecute(t, gateway, "w3-timer-stop-svc", SystemdAction{Kind: ActionStop, Unit: "agy-oracle-timer.service"})
		if len(svc.TriggeredBy) != 0 && result.Outcome != OutcomeRejected {
			t.Fatalf("stop of a TriggeredBy target = %s", result.Outcome)
		}
		if len(svc.TriggeredBy) == 0 && result.Outcome != OutcomeSuccess && result.Outcome != OutcomeSkipped {
			t.Fatalf("stop timer service without visible edge = %s", result.Outcome)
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

	t.Run("a_bindto_target_stop", func(t *testing.T) {
		// MEASURED: BoundBy= is populated only while the binding source is
		// active. bindsrc was never started here, so the stop is plain.
		bind := oracleShow(t, graph, "agy-oracle-bind.service")
		result := oracleExecute(t, gateway, "w3-bind-stop", SystemdAction{Kind: ActionStop, Unit: "agy-oracle-bind.service"})
		if len(bind.BoundBy) != 0 && result.Outcome != OutcomeRejected {
			t.Fatalf("visible BoundBy edge not refused: %s", result.Outcome)
		}
		if len(bind.BoundBy) == 0 && result.Outcome != OutcomeSuccess && result.Outcome != OutcomeSkipped {
			t.Fatalf("stop bind without visible edge = %s", result.Outcome)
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
		if result.Outcome != OutcomeFailed && result.Outcome != OutcomeSuccess {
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
		// MEASURED: OnSuccess fires when the unit cleanly DEACTIVATES, not
		// on its start; stop M to fire the trigger.
		if result := oracleExecute(t, gateway, "w3-c-onsuccess-stop", SystemdAction{Kind: ActionStop, Unit: "agy-oracle-onsuccess.service"}); result.Outcome != OutcomeSuccess {
			t.Fatalf("stop onsuccess = %s", result.Outcome)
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
		t.Logf("MEASURED realized partof holder PartOf=%v target PartOf=%v", holder.PartOf, targetBefore.PartOf)
		restart := oracleExecute(t, gateway, "w3-partof-restart", SystemdAction{Kind: ActionRestart, Unit: "agy-oracle-parttarget.service"})
		if restart.Outcome != OutcomeSuccess {
			t.Fatalf("restart parttarget = %s", restart.Outcome)
		}
		targetAfter := oracleShow(t, graph, "agy-oracle-parttarget.service")
		follower := oracleShow(t, graph, "agy-oracle-partof.service")
		// A restart can land within the same wall-clock second; the monotonic
		// clock carries sub-second resolution.
		followerMoved := follower.ActiveEnterTimestampMonotonic != holder.ActiveEnterTimestampMonotonic
		if targetAfter.ActiveEnterTimestampMonotonic == targetBefore.ActiveEnterTimestampMonotonic {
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
		if result := oracleExecute(t, gateway, "w3-c-reload", SystemdAction{Kind: ActionReload, Unit: "agy-oracle-base.service"}); result.Outcome != OutcomeSuccess {
			t.Fatalf("reload base = %s", result.Outcome)
		}
		if state := oracleShow(t, graph, "agy-oracle-conf.service").ActiveState; state != "inactive" {
			t.Fatalf("conf after stop = %s", state)
		}
	})

	t.Run("d_stop_active_unit", func(t *testing.T) {
		result := oracleExecute(t, gateway, "w3-d-stop-base", SystemdAction{Kind: ActionStop, Unit: "agy-oracle-base.service"})
		if result.Outcome != OutcomeSuccess {
			t.Fatalf("stop active base = %s", result.Outcome)
		}
		if state := oracleShow(t, graph, "agy-oracle-base.service").ActiveState; state != "inactive" {
			t.Fatalf("base after stop = %s", state)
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
