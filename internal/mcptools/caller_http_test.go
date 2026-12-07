package mcptools

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/tphakala/agy-mcp/v2/internal/config"
	"github.com/tphakala/agy-mcp/v2/internal/manager"
	"github.com/tphakala/agy-mcp/v2/internal/policy"
)

func TestHTTPACLInitializeAndToolCall(t *testing.T) {
	token := "integration-token"
	sum := sha256.Sum256([]byte(token))
	mgr := manager.New(config.Config{HTTPGuard: config.HTTPGuard{SessionTimeout: 30 * time.Minute, MaxSessions: 128, MaxInflight: 8, RatePerSec: 20}, Policy: policy.Policy{
		Profile: policy.ProfilePi, RequireHTTPToken: true,
		AllowedHosts: []string{"127.0.0.1"},
		ClientACL:    &policy.ClientACL{SchemaVersion: 1, Callers: []policy.CallerACL{{CallerID: "pi-main", TokenSHA256: hex.EncodeToString(sum[:]), MaxAccess: policy.AccessOps}}},
	}})
	srv := httptest.NewServer(HTTPHandler(mgr, ""))
	defer srv.Close()
	post := func(body string, session string) *http.Response {
		req, err := http.NewRequest(http.MethodPost, srv.URL, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		if session != "" {
			req.Header.Set("MCP-Protocol-Version", "2025-03-26")
			req.Header.Set("MCP-Session-Id", session)
		}
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	resp := post(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}`, "")
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("initialize status=%d body=%s", resp.StatusCode, b)
	}
	session := resp.Header.Get("MCP-Session-Id")
	if session == "" {
		t.Fatalf("initialize returned no session id: %s", b)
	}
	resp = post(`{"jsonrpc":"2.0","method":"notifications/initialized"}`, session)
	resp.Body.Close()
	resp = post(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`, session)
	defer resp.Body.Close()
	b, _ = io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || !bytes.Contains(b, []byte(`"name":"agy_run"`)) {
		t.Fatalf("tools/list status=%d body=%s", resp.StatusCode, b)
	}
}
