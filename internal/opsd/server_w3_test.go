package opsd

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestNewServerRequiresOpsCeiling(t *testing.T) {
	base := Config{
		InstanceID: "instance-a", LedgerDir: filepath.Join(t.TempDir(), "ledger"),
		Secret: []byte(strings.Repeat("k", 32)), ControlSocket: filepath.Join(t.TempDir(), "ctl.sock"),
		JobSocketDir: filepath.Join(t.TempDir(), "jobs"), HistoryDir: filepath.Join(t.TempDir(), "history"),
		OpsIssuedMarker: filepath.Join(t.TempDir(), "ops-issued"),
		DomainEmpty:     func() (bool, error) { return true, nil }, JobDomainEmpty: func(string) (bool, error) { return true, nil },
	}
	for _, ceiling := range []string{"", "read-only", "workspace-write"} {
		base.AccessCeiling = ceiling
		if _, err := NewServer(base); err == nil || !strings.Contains(err.Error(), "only the ops ceiling") {
			t.Fatalf("ceiling %q = %v", ceiling, err)
		}
	}
}
