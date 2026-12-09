package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/tphakala/agy-mcp/v2/internal/opsd"
)

func opsdMain(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("opsd", flag.ContinueOnError)
	flags.SetOutput(stderr)
	configPath := flags.String("config", "", "path to the owner-only opsd JSON configuration")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if *configPath == "" {
		fmt.Fprintln(stderr, "usage: agy-mcp opsd -config <path>")
		return 2
	}
	cfg, err := opsd.LoadFileConfig(*configPath)
	if err != nil {
		fmt.Fprintf(stderr, "opsd config: %v\n", err)
		return 1
	}
	secret, err := cfg.Secret()
	if err != nil {
		fmt.Fprintf(stderr, "opsd secret: %v\n", err)
		return 1
	}
	server, err := opsd.NewServer(opsdServerConfig(cfg, secret))
	if err != nil {
		fmt.Fprintf(stderr, "opsd: %v\n", err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := server.Start(ctx); err != nil {
		fmt.Fprintf(stderr, "opsd: %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, "opsd stopped")
	return 0
}

// opsdServerConfig maps the validated file config to the server config. Keeping
// the mapping pure makes the security-critical marker and per-job checker wiring
// testable without starting sockets.
func opsdServerConfig(cfg opsd.FileConfig, secret []byte) opsd.Config {
	helperPath, _ := filepath.Abs(os.Args[0])
	return opsd.Config{
		InstanceID: cfg.InstanceID, LedgerDir: cfg.LedgerDir, Secret: secret,
		ControlSocket: cfg.ControlSocket, JobSocketDir: cfg.JobSocketDir,
		HistoryDir: cfg.HistoryDir, OpsIssuedMarker: cfg.OpsIssuedMarker,
		AccessCeiling: "ops", SystemdPath: cfg.SystemdPath, SystemdUnits: cfg.SystemdUnits,
		ScriptRoot: cfg.ScriptRoot, ScriptSpecs: cfg.ScriptSpecs,
		ScriptHelperPath: helperPath,
		DomainEmpty:      func() (bool, error) { return opsd.CgroupDomainEmpty(cfg.DomainCgroup) },
		JobDomainEmpty: func(jobID string) (bool, error) {
			return opsd.CgroupDomainEmpty(filepath.Join(cfg.DomainCgroup, jobID))
		},
	}
}

// opsCallSocket is the fixed in-namespace path of the job's own gateway
// socket. The launcher binds exactly one socket there (the job's own, from
// AGY_WORKER_OPS_JOB_ID), so the client needs no other address and can name
// no other job. It is a variable only so tests can point it at a fixture.
var opsCallSocket = "/run/agy-ops/job.sock"

// opsCallTTL is the fixed ticket lifetime of the narrow client. It is not a
// flag on purpose: the client is one-shot, so a longer window would only
// widen the reuse period of a ticket whose result was never observed.
const opsCallTTL = 2 * time.Minute

// opsCallMain is the worker-side narrow client (`agy-ops` in the worker
// view): issue a ticket on the job's own socket and immediately execute it.
// The flag surface is the whole contract - systemd kind+unit or a registered
// script name, nothing else - and the socket is fixed, so no argument can
// redirect the client at another job's socket or the control socket.
// Outcomes print as JSON on stdout; only a success outcome exits 0.
func opsCallMain(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("agy-ops", flag.ContinueOnError)
	flags.SetOutput(stderr)
	var action, kind, unit, name string
	flags.StringVar(&action, "action", "", "systemd | script")
	flags.StringVar(&kind, "kind", "", "systemd action kind: start, stop, restart, try-restart or reload")
	flags.StringVar(&unit, "unit", "", "systemd unit (for --action systemd)")
	flags.StringVar(&name, "name", "", "registered script name (for --action script)")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if flags.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, "agy-ops: unexpected positional arguments")
		return 2
	}
	client := opsd.NewJobClient(opsCallSocket, "")
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	var result opsd.ActionResult
	var err error
	switch action {
	case "systemd":
		if kind == "" || unit == "" {
			_, _ = fmt.Fprintln(stderr, "agy-ops: --action systemd requires --kind and --unit")
			return 2
		}
		act := opsd.SystemdAction{Kind: opsd.ActionKind(kind), Unit: unit}
		ticket, terr := client.IssueSystemd(ctx, act, opsCallTTL)
		if terr != nil {
			_, _ = fmt.Fprintf(stderr, "agy-ops: issue: %v\n", terr)
			return 1
		}
		result, err = client.ExecuteSystemd(ctx, ticket, act)
	case "script":
		if name == "" {
			_, _ = fmt.Fprintln(stderr, "agy-ops: --action script requires --name")
			return 2
		}
		ticket, terr := client.IssueScript(ctx, name, opsCallTTL)
		if terr != nil {
			_, _ = fmt.Fprintf(stderr, "agy-ops: issue: %v\n", terr)
			return 1
		}
		result, err = client.ExecuteScript(ctx, ticket, name)
	default:
		_, _ = fmt.Fprintln(stderr, "agy-ops: --action must be systemd or script")
		return 2
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "agy-ops: %v\n", err)
		return 1
	}
	b, merr := json.Marshal(result)
	if merr != nil {
		_, _ = fmt.Fprintf(stderr, "agy-ops: encode result: %v\n", merr)
		return 1
	}
	_, _ = fmt.Fprintln(stdout, string(b))
	if result.Outcome != opsd.OutcomeSuccess {
		return 1
	}
	return 0
}
