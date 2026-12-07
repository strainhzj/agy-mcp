package manager

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/tphakala/agy-mcp/v2/internal/opsd"
)

// CheckInterlock enforces the monotonic operations marker before any
// admission or probe. Missing/false is the pristine path. True or malformed
// requires a reachable opsd with the same instance id, a true ledger bit, no
// unresolved actions and an active instance. Any contradiction fails closed.
func (m *Manager) CheckInterlock() error {
	path := m.cfg.Policy.OpsIssuedFile
	if path == "" {
		return nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("operations interlock: read marker: %w", err)
	}
	state := strings.TrimSpace(string(b))
	if state == "false" {
		return nil
	}
	if state != "true" {
		return fmt.Errorf("operations interlock: marker is malformed; all admission refused")
	}
	socket := m.cfg.Policy.OpsdSocket
	if socket == "" {
		return fmt.Errorf("operations interlock: ops-issued is true but no ctl socket is configured")
	}
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socket)
	}}
	client := &http.Client{Transport: transport, Timeout: 2 * time.Second}
	resp, err := client.Get("http://opsd/status")
	if err != nil {
		return fmt.Errorf("operations interlock: opsd unreachable; all admission refused: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("operations interlock: opsd status returned %s", resp.Status)
	}
	var status opsd.Status
	if err := json.NewDecoder(resp.Body).Decode(&status); err != nil {
		return fmt.Errorf("operations interlock: invalid opsd status: %w", err)
	}
	return checkOpsdStatus(status, m.cfg.InstanceID)
}

func checkOpsdStatus(status opsd.Status, instanceID string) error {
	if status.InstanceID != instanceID || !status.OpsIssued {
		return fmt.Errorf("operations interlock: marker and ledger identity/state disagree")
	}
	if len(status.Unresolved) != 0 {
		return fmt.Errorf("operations interlock: gateway_unresolved (%s); all admission refused", strings.Join(status.Unresolved, ", "))
	}
	if status.Instance != opsd.InstanceActive {
		return fmt.Errorf("operations interlock: instance is %s; all admission refused", status.Instance)
	}
	return nil
}
