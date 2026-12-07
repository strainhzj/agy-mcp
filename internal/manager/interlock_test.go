package manager

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tphakala/agy-mcp/v2/internal/opsd"
)

func TestCheckInterlockPristineAndMalformed(t *testing.T) {
	dir := t.TempDir()
	m := newManager(t, managerOpts{})
	m.cfg.Policy.OpsIssuedFile = filepath.Join(dir, "missing")
	if err := m.CheckInterlock(); err != nil {
		t.Fatalf("missing marker = %v", err)
	}
	if err := os.WriteFile(m.cfg.Policy.OpsIssuedFile, []byte("false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := m.CheckInterlock(); err != nil {
		t.Fatalf("false marker = %v", err)
	}
	if err := os.WriteFile(m.cfg.Policy.OpsIssuedFile, []byte("maybe\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := m.CheckInterlock(); err == nil || !strings.Contains(err.Error(), "malformed") {
		t.Fatalf("malformed marker = %v", err)
	}
}

func TestCheckInterlockIssuedRequiresCtl(t *testing.T) {
	dir := t.TempDir()
	m := newManager(t, managerOpts{})
	m.cfg.Policy.OpsIssuedFile = filepath.Join(dir, "issued")
	if err := os.WriteFile(m.cfg.Policy.OpsIssuedFile, []byte("true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := m.CheckInterlock(); err == nil || !strings.Contains(err.Error(), "no ctl socket") {
		t.Fatalf("issued without ctl = %v", err)
	}
	m.cfg.Policy.OpsdSocket = filepath.Join(dir, "missing.sock")
	if err := m.CheckInterlock(); err == nil || !strings.Contains(err.Error(), "unreachable") {
		t.Fatalf("unreachable ctl = %v", err)
	}
}

func TestCheckOpsdStatusFailClosed(t *testing.T) {
	base := opsd.Status{InstanceID: "instance-a", Instance: opsd.InstanceActive, OpsIssued: true}
	if err := checkOpsdStatus(base, "instance-a"); err != nil {
		t.Fatalf("active reconciled ledger = %v", err)
	}
	for name, status := range map[string]opsd.Status{
		"wrong instance": {InstanceID: "other", Instance: opsd.InstanceActive, OpsIssued: true},
		"false bit":      {InstanceID: "instance-a", Instance: opsd.InstanceActive},
		"unresolved":     {InstanceID: "instance-a", Instance: opsd.InstanceActive, OpsIssued: true, Unresolved: []string{"a"}},
		"retiring":       {InstanceID: "instance-a", Instance: opsd.InstanceRetiring, OpsIssued: true},
		"retired":        {InstanceID: "instance-a", Instance: opsd.InstanceRetired, OpsIssued: true},
	} {
		if err := checkOpsdStatus(status, "instance-a"); err == nil {
			t.Fatalf("%s passed interlock", name)
		}
	}
}
