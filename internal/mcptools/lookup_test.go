package mcptools

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/tphakala/agy-mcp/v2/internal/config"
	"github.com/tphakala/agy-mcp/v2/internal/jobstore"
	"github.com/tphakala/agy-mcp/v2/internal/manager"
	"github.com/tphakala/agy-mcp/v2/internal/policy"
)

// stageKeyedJob writes one finished, keyed job into a fresh state dir and
// returns a manager over it with the job's id. The meta carries the caller
// and the idempotency key the same way StartJob persists them, and a
// supervisor PID so the record is not a failed-creation remnant.
func stageKeyedJob(t *testing.T, key, caller string) (*manager.Manager, string, string) {
	t.Helper()
	stateDir := t.TempDir()
	jobID := "job-lookup-staged-1"
	store := jobstore.New(stateDir)
	dir, err := store.Create(jobstore.Meta{
		ID:             jobID,
		StartedAt:      time.Now(),
		Args:           []string{"--output-format", "stream-json"},
		PID:            424242,
		IdempotencyKey: key,
		Caller:         caller,
	})
	if err != nil {
		t.Fatalf("create job: %v", err)
	}
	if err := os.WriteFile(jobstore.OutPath(dir), []byte("LOOKUP RESULT"), 0o600); err != nil {
		t.Fatalf("write out: %v", err)
	}
	if err := store.WriteExitCode(jobID, 0); err != nil {
		t.Fatalf("write exit code: %v", err)
	}
	mgr := manager.New(config.Config{StateDir: stateDir, DefaultTimeout: time.Minute, MaxConcurrency: 4})
	return mgr, jobID, stateDir
}

// lookupPayload decodes a lookup tool result's structured content.
func lookupPayload(t *testing.T, sc any) map[string]any {
	t.Helper()
	m, ok := sc.(map[string]any)
	if !ok {
		t.Fatalf("structured content is %T, want map[string]any: %v", sc, sc)
	}
	return m
}

// callLookup calls agy_lookup_by_key and returns the structured payload. It
// fails the test on a transport error but returns IsError responses as-is, so
// each assertion decides what an error means for its case.
func callLookup(t *testing.T, cs *mcp.ClientSession, key string) (map[string]any, *mcp.CallToolResult) {
	t.Helper()
	res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{
		Name:      toolAgyLookup,
		Arguments: map[string]any{"idempotency_key": key},
	})
	if err != nil {
		t.Fatalf("agy_lookup_by_key: %v", err)
	}
	return lookupPayload(t, res.StructuredContent), res
}

// countJobs counts the job dirs under a state dir; every top-level entry of
// the store root is a job dir.
func countJobs(t *testing.T, stateDir string) int {
	t.Helper()
	entries, err := os.ReadDir(stateDir)
	if err != nil {
		t.Fatalf("read state dir: %v", err)
	}
	return len(entries)
}

// TestLookupToolMissIsExactlyFoundFalse pins the miss shape: an unknown key
// answers exactly {"found": false} with no other field, so a reconciliation
// loop cannot mistake a miss for a hit. Removing the early return in the
// handler (or any stray populated field) turns the shape assertion red.
func TestLookupToolMissIsExactlyFoundFalse(t *testing.T) {
	mgr, _, _ := stageKeyedJob(t, "known-key", "")
	cs := connect(t, mgr, nil)
	payload, res := callLookup(t, cs, "no-such-key")
	if res.IsError {
		t.Fatalf("unknown key answered a tool error: %+v", res)
	}
	if len(payload) != 1 {
		t.Fatalf("miss payload = %v, want exactly {found: false}", payload)
	}
	if found, ok := payload["found"].(bool); !ok || found {
		t.Fatalf("miss payload found = %v, want false", payload["found"])
	}
}

// TestLookupToolRefusesEmptyAndUnknownFields pins the input boundary: an
// empty key is an explicit tool error, an unknown top-level field is refused
// by the strict schema, and a non-string key never reaches the handler.
func TestLookupToolRefusesEmptyAndUnknownFields(t *testing.T) {
	mgr, _, _ := stageKeyedJob(t, "known-key", "")
	cs := connect(t, mgr, nil)

	for _, tc := range []struct {
		name      string
		arguments map[string]any
	}{
		{"empty key", map[string]any{"idempotency_key": ""}},
		{"unknown top-level field", map[string]any{"idempotency_key": "k", "job_id": "probe"}},
		{"non-string key", map[string]any{"idempotency_key": 7}},
		{"missing key", map[string]any{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{
				Name:      toolAgyLookup,
				Arguments: tc.arguments,
			})
			if err != nil || !res.IsError {
				t.Fatalf("err=%v isError=%v, want an explicit refusal", err, res.IsError)
			}
		})
	}
}

// TestLookupToolHitCarriesStatusFields pins the hit shape and the red line at
// the tool boundary: the fields are the same ones agy_status would report,
// the answer repeats identically, the job is NOT marked collected (only a
// tool returning the outcome may), and no job is created. Removing the
// found-branch mapping (or the collected-marker absence) turns this red.
func TestLookupToolHitCarriesStatusFields(t *testing.T) {
	mgr, id, stateDir := stageKeyedJob(t, "hit-key", "")
	cs := connect(t, mgr, nil)

	payload, res := callLookup(t, cs, "hit-key")
	if res.IsError {
		t.Fatalf("hit answered a tool error: %+v", res)
	}
	if payload["found"] != true {
		t.Fatalf("found = %v, want true", payload["found"])
	}
	if payload["job_id"] != id {
		t.Fatalf("job_id = %v, want %s", payload["job_id"], id)
	}
	if payload["state"] != manager.StateDone {
		t.Fatalf("state = %v, want done", payload["state"])
	}
	if payload["result"] != "LOOKUP RESULT" {
		t.Fatalf("result = %v, want the staged out text", payload["result"])
	}
	if _, ok := payload["created_at"].(string); !ok {
		t.Fatalf("created_at = %v, want an RFC 3339 string", payload["created_at"])
	}
	if _, ok := payload["finished_at"].(string); !ok {
		t.Fatalf("finished_at = %v, want an RFC 3339 string", payload["finished_at"])
	}

	// Red line: a hit is not a collection. The collected marker stays
	// unwritten, so a completion hook still wakes the session that owns the
	// job, and the answer repeats identically with no job created.
	if mgr.Collected(id) {
		t.Fatal("lookup marked the job collected")
	}
	idsBefore := countJobs(t, stateDir)
	payload2, _ := callLookup(t, cs, "hit-key")
	if payload2["job_id"] != payload["job_id"] || payload2["state"] != payload["state"] {
		t.Fatalf("repeat hit drifted: %v vs %v", payload2, payload)
	}
	idsAfter := countJobs(t, stateDir)
	if idsBefore != idsAfter {
		t.Fatalf("lookup changed the number of jobs: %d before, %d after", idsBefore, idsAfter)
	}
}

// aclLookupCaller wraps one authenticated HTTP client against an ACL server:
// it performs the initialize handshake under the caller's token and returns
// a poster for subsequent requests on that session.
type aclLookupCaller struct {
	post func(payload string) string
}

// aclLookupFixture builds an HTTP server whose caller ACL resolves two
// identities: pi-main owns the staged job, audit carries read_all. The
// policy is deliberately not protected: the caller scoping under test lives
// in the CallerScope comparison (which the auth middleware's TokenInfo
// feeds), not in the protected profile's ownership records, and keeping the
// profile off lets the fixture stage jobs without manager-internal helpers.
func aclLookupFixture(t *testing.T) (newCaller func(token string) aclLookupCaller, stateDir string, ownerJobID string) {
	t.Helper()
	hash := func(token string) string {
		sum := sha256.Sum256([]byte(token))
		return hex.EncodeToString(sum[:])
	}
	stateDir = t.TempDir()
	store := jobstore.New(stateDir)
	dir, err := store.Create(jobstore.Meta{
		ID:             "job-a-owned",
		StartedAt:      time.Now(),
		PID:            424242,
		IdempotencyKey: "caller-a-key",
		Caller:         "pi-main",
	})
	if err != nil {
		t.Fatalf("create job: %v", err)
	}
	if err := os.WriteFile(jobstore.OutPath(dir), []byte("owned answer"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := store.WriteExitCode("job-a-owned", 0); err != nil {
		t.Fatal(err)
	}
	mgr := manager.New(config.Config{
		HTTPGuard:      config.HTTPGuard{SessionTimeout: 30 * time.Minute, MaxSessions: 128, MaxInflight: 8, RatePerSec: 20},
		StateDir:       stateDir,
		MaxConcurrency: 4,
		Policy: policy.Policy{
			RequireHTTPToken: true,
			ClientACL: &policy.ClientACL{
				SchemaVersion: policy.ClientACLVersion,
				Callers: []policy.CallerACL{
					{CallerID: "pi-main", TokenSHA256: hash("token-a"), MaxAccess: policy.AccessReadOnly},
					{CallerID: "audit", TokenSHA256: hash("token-b"), MaxAccess: policy.AccessReadOnly, ReadAll: true},
				},
			},
		},
	})
	srv := httptest.NewServer(HTTPHandler(mgr, ""))
	t.Cleanup(srv.Close)

	newCaller = func(token string) aclLookupCaller {
		do := func(payload string, withSession string) (*http.Response, string) {
			req, err := http.NewRequest(http.MethodPost, srv.URL, strings.NewReader(payload))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+token)
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept", "application/json, text/event-stream")
			if withSession != "" {
				req.Header.Set("MCP-Session-Id", withSession)
			}
			resp, err := srv.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			b, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatal(err)
			}
			// 202 is the streamable transport's accepted-no-reply answer, which
			// the initialized notification legitimately gets; other codes fail.
			if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusAccepted {
				t.Fatalf("caller %s: status=%d body=%s", token, resp.StatusCode, b)
			}
			return resp, string(b)
		}
		resp, _ := do(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}`, "")
		session := resp.Header.Get("MCP-Session-Id")
		do(`{"jsonrpc":"2.0","method":"notifications/initialized"}`, session)
		return aclLookupCaller{post: func(payload string) string {
			_, body := do(payload, session)
			return body
		}}
	}
	return newCaller, stateDir, "job-a-owned"
}

// lookupCallBody is the tools/call payload for one key.
func lookupCallBody(key string) string {
	return `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"agy_lookup_by_key","arguments":{"idempotency_key":"` + key + `"}}}`
}

// TestLookupHTTPCallerScoped pins NEG-2 end to end through the real auth
// pipeline: caller A's key answers found=true to A (naming the job A created)
// and found=false to B, with or without read_all, so a cross-caller probe
// cannot even confirm a job exists. Removing the caller comparison in
// LookupForKey (or the ACL middleware's TokenInfo binding) turns this red.
func TestLookupHTTPCallerScoped(t *testing.T) {
	newCaller, _, ownerID := aclLookupFixture(t)

	owner := newCaller("token-a")
	body := owner.post(lookupCallBody("caller-a-key"))
	if !strings.Contains(body, `"found":true`) || !strings.Contains(body, ownerID) {
		t.Fatalf("owner lookup body = %s, want found=true with the job id", body)
	}

	auditor := newCaller("token-b")
	body = auditor.post(lookupCallBody("caller-a-key"))
	if strings.Contains(body, `"found":true`) || strings.Contains(body, ownerID) {
		t.Fatalf("cross-caller lookup body = %s, want no trace of the job", body)
	}
	if !strings.Contains(body, `"found":false`) {
		t.Fatalf("cross-caller lookup body = %s, want found=false", body)
	}
}

// TestLookupHTTPMissCreatesNothing pins NEG-1 over the HTTP pipeline: a miss
// is found=false and the store holds no new job afterwards. Removing the
// found=false fall-through turns the first assertion red.
func TestLookupHTTPMissCreatesNothing(t *testing.T) {
	newCaller, stateDir, ownerID := aclLookupFixture(t)
	caller := newCaller("token-a")
	body := caller.post(lookupCallBody("never-seen-key"))
	if !strings.Contains(body, `"found":false`) || strings.Contains(body, ownerID) {
		t.Fatalf("miss body = %s, want found=false naming no job", body)
	}
	ids, err := jobstore.New(stateDir).List()
	if err != nil {
		t.Fatal(err)
	}
	if len(ids) != 1 {
		t.Fatalf("store holds %d jobs after a miss, want the 1 staged one", len(ids))
	}
}
