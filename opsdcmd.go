package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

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
		AccessCeiling: "ops", SystemdPath: cfg.SystemdPath,
		ScriptRoot: cfg.ScriptRoot, ScriptSpecs: cfg.ScriptSpecs,
		ScriptHelperPath: helperPath,
		DomainEmpty:      func() (bool, error) { return opsd.CgroupDomainEmpty(cfg.DomainCgroup) },
		JobDomainEmpty: func(jobID string) (bool, error) {
			return opsd.CgroupDomainEmpty(filepath.Join(cfg.DomainCgroup, jobID))
		},
	}
}
