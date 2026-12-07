package main

import (
	"testing"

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
