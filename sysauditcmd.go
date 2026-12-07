package main

import (
	"context"
	"flag"
	"fmt"
	"io"

	"github.com/tphakala/agy-mcp/v2/internal/sysaudit"
)

func sysauditMain(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("sysaudit", flag.ContinueOnError)
	fs.SetOutput(stderr)
	logPath := fs.String("log", "", "append-only JSON-lines syscall audit path")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *logPath == "" || fs.NArg() == 0 {
		fmt.Fprintln(stderr, "usage: agy-mcp sysaudit --log PATH -- COMMAND [ARG ...]")
		return 2
	}
	code, err := sysaudit.Run(context.Background(), *logPath, fs.Args())
	if err != nil {
		fmt.Fprintf(stderr, "sysaudit: %v\n", err)
		return 1
	}
	return code
}
