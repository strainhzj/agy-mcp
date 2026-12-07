//go:build !linux || !amd64

package sysaudit

import (
	"context"
	"errors"
)

// Event is one observed syscall.
type Event struct {
	PID     int      `json:"pid"`
	Syscall string   `json:"syscall"`
	Path    string   `json:"path,omitempty"`
	Argv    []string `json:"argv,omitempty"`
	Address string   `json:"address,omitempty"`
	Result  int64    `json:"result"`
}

// Run fails closed where the ptrace auditor is not implemented.
func Run(context.Context, string, []string) (int, error) {
	return 1, errors.New("syscall audit is supported only on linux/amd64")
}
