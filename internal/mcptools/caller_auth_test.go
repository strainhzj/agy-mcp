package mcptools

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/tphakala/agy-mcp/v2/internal/policy"
)

// aclPolicy builds a policy with one caller row for tokenA and one
// read-all row for tokenB, hashed the way the deployment stores them.
func aclPolicy() policy.Policy {
	hash := func(token string) string {
		sum := sha256.Sum256([]byte(token))
		return hex.EncodeToString(sum[:])
	}
	return policy.Policy{
		ClientACL: &policy.ClientACL{
			SchemaVersion: policy.ClientACLVersion,
			Callers: []policy.CallerACL{
				{CallerID: "pi-main", TokenSHA256: hash("token-a"), MaxAccess: policy.AccessWorkspaceWrite},
				{CallerID: "audit", TokenSHA256: hash("token-b"), MaxAccess: policy.AccessReadOnly, ReadAll: true},
			},
		},
	}
}

// TestWithCallerAuthResolvesTokenToCaller pins the per-request identity
// (design section 4.2-2): the middleware verifies the presented token against
// the ACL table and the handler sees TokenInfo.UserID as the caller row's id.
// Removing the TokenInfo fill in withCallerAuth's verifier turns this red.
func TestWithCallerAuthResolvesTokenToCaller(t *testing.T) {
	pol := aclPolicy()
	var gotCaller string
	h := withCallerAuth(pol, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ti := auth.TokenInfoFromContext(r.Context()); ti != nil {
			gotCaller = ti.UserID
		}
	}))
	req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	req.Header.Set("Authorization", "Bearer token-a")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid caller token got status %d", rec.Code)
	}
	if gotCaller != "pi-main" {
		t.Fatalf("handler saw caller %q, want pi-main", gotCaller)
	}
}

// TestWithCallerAuthRefusesUnknownToken pins the fail-closed half: a token
// outside the table is rejected, never accepted as an anonymous caller.
func TestWithCallerAuthRefusesUnknownToken(t *testing.T) {
	pol := aclPolicy()
	h := withCallerAuth(pol, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	req.Header.Set("Authorization", "Bearer not-in-the-table")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unknown token got status %d, want 401", rec.Code)
	}
}

// TestCallerIDFromRequest pins the extraction the run handlers use: the
// typed request carries Extra.TokenInfo straight from the transport, and a
// nil Extra (stdio, or no ACL) reads as no caller.
func TestCallerIDFromRequest(t *testing.T) {
	req := &mcp.CallToolRequest{Extra: &mcp.RequestExtra{TokenInfo: &auth.TokenInfo{UserID: "audit"}}}
	if got := callerID(req); got != "audit" {
		t.Fatalf("callerID = %q, want audit", got)
	}
	if got := callerID(&mcp.CallToolRequest{}); got != "" {
		t.Fatalf("callerID without TokenInfo = %q, want empty", got)
	}
	if got := callerID(nil); got != "" {
		t.Fatalf("callerID(nil) = %q, want empty", got)
	}
}

// TestCallerIDShapeGuard pins that the helper returns exactly what the
// transport carried: caller ids flow into job records and logs, so no
// trimming or case-folding may alter the identity between auth and handler.
func TestCallerIDShapeGuard(t *testing.T) {
	uid := " Pi-Main "
	req := &mcp.CallToolRequest{Extra: &mcp.RequestExtra{TokenInfo: &auth.TokenInfo{UserID: uid}}}
	if got := callerID(req); got != uid {
		t.Fatalf("callerID altered the transport identity: %q", got)
	}
}
