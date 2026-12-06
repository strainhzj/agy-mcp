package mcptools

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/tphakala/agy-mcp/v2/internal/manager"
	"github.com/tphakala/agy-mcp/v2/internal/policy"
)

// ServeStdio runs the server over stdio until the client disconnects or ctx is
// cancelled. stdout is the JSON-RPC stream; callers must keep all logging on
// stderr.
func ServeStdio(ctx context.Context, mgr *manager.Manager) error {
	return NewServer(mgr).Run(ctx, &mcp.StdioTransport{})
}

// HTTPHandler returns an http.Handler that serves the agy tools over the
// Streamable HTTP transport. The same manager backs every session.
//
// The handler is wrapped with cross-origin protection: a state-changing
// cross-origin browser POST (signalled by Sec-Fetch-Site or a mismatched Origin)
// is rejected with 403. Requests with no Origin/Sec-Fetch-Site (the normal
// non-browser MCP clients) are treated as same-origin and pass through, so this
// hardening does not affect Claude Code, Cursor, or the go-sdk client.
//
// When token is non-empty, a bearer-token check is applied in front of the
// cross-origin protection: a request without a matching Authorization: Bearer
// <token> header is rejected with 401. An empty token leaves HTTP mode
// unauthenticated (the default).
//
// Under a protected profile an additional Host allowlist sits inside the
// bearer check (see withAllowedHosts): the profile disables the SDK's
// localhost Host check so a bridge-published Host header can reach the
// JSON-RPC layer, and the allowlist is the replacement that keeps the check's
// value. A Host outside the configured set is refused with 403.
func HTTPHandler(mgr *manager.Manager, token string) http.Handler {
	// The transport limits (idle session timeout and friends) come from the
	// resolved policy; zero limits leave the options nil, which is exactly the
	// SDK's upstream default behavior. Request size is bounded by the SDK's
	// own default body cap (4 MiB).
	var opts *mcp.StreamableHTTPOptions
	var pol policy.Policy
	if mgr != nil {
		pol = mgr.Policy()
		if g := mgr.HTTPGuard(); g.Limited() {
			opts = &mcp.StreamableHTTPOptions{SessionTimeout: g.SessionTimeout}
		}
		// A protected instance is published to its sandboxed clients through a
		// dedicated bridge, so the Host header names the published address
		// while the server itself binds loopback: the SDK's localhost Host
		// check would reject exactly the deployment shape this profile exists
		// for. The check defends browsers against DNS rebinding, and the
		// cross-origin protection below plus the profile's mandatory bearer
		// token are the two checks that actually cover that attack here, so
		// only a protected deployment disables it. The Host allowlist
		// (withAllowedHosts) is what replaces the check it turns off.
		if pol.Protected() {
			if opts == nil {
				opts = &mcp.StreamableHTTPOptions{}
			}
			opts.DisableLocalhostProtection = true
		}
	}
	streamable := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server {
		return NewServer(mgr)
	}, opts)
	var h http.Handler = streamable
	if mgr != nil {
		h = installGuard(mgr.HTTPGuard(), h)
	}
	h = withAllowedHosts(pol, h)
	// The bearer check depends on the deployment's auth shape: a caller ACL
	// table replaces the single shared token with per-caller verification
	// (design section 4.2-2), and the legacy check does not run alongside it.
	crossOrigin := http.NewCrossOriginProtection().Handler(h)
	if pol.ClientACL != nil {
		return withCallerAuth(pol, crossOrigin)
	}
	return withBearerAuth(token, crossOrigin)
}

// withCallerAuth verifies the presented bearer token against the caller ACL
// table through the SDK's native middleware (design section 4.2-2): a valid
// token fills Extra.TokenInfo per request (UserID = the caller row's id,
// which the tool handlers read to scope jobs), an unknown token is an
// auth.ErrInvalidToken, and AllowMissingExpiration opts out of the OAuth
// expiry check because ACL rows carry no expiry. Per-caller tokens replace
// the single shared token entirely: the legacy single-token check does not
// run alongside the table.
func withCallerAuth(pol policy.Policy, h http.Handler) http.Handler {
	verifier := func(_ context.Context, token string, _ *http.Request) (*auth.TokenInfo, error) {
		sum := sha256.Sum256([]byte(token))
		row, ok := pol.ClientACL.TokenCaller(hex.EncodeToString(sum[:]))
		if !ok {
			return nil, fmt.Errorf("%w: unknown token", auth.ErrInvalidToken)
		}
		return &auth.TokenInfo{
			UserID: row.CallerID,
			Extra: map[string]any{
				"agy_max_access": string(row.MaxAccess),
				"agy_read_all":   row.ReadAll,
			},
		}, nil
	}
	return auth.RequireBearerToken(verifier, &auth.RequireBearerTokenOptions{AllowMissingExpiration: true})(h)
}

// withAllowedHosts refuses a request whose Host header is outside the
// policy's allowlist, and is a pass-through when the allowlist is empty (the
// unrestricted upstream behavior, where the SDK's own localhost check stays
// in charge).
//
// It sits inside the bearer check, so an unauthenticated caller learns
// nothing about which Hosts are accepted: a wrong token gets 401 whatever
// Host it names, and a correct token with a wrong Host gets 403.
func withAllowedHosts(pol policy.Policy, h http.Handler) http.Handler {
	if len(pol.AllowedHosts) == 0 {
		return h
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !pol.HostAllowed(r.Host) {
			http.Error(w, "host not allowed", http.StatusForbidden)
			return
		}
		h.ServeHTTP(w, r)
	})
}

// withBearerAuth wraps h to require Authorization: Bearer <token>. An empty token
// disables the check and returns h unchanged.
//
// The auth-scheme is matched case-insensitively (RFC 7235 makes it case-insensitive,
// so "bearer"/"BEARER" are accepted). The token is compared by its fixed-size SHA-256
// digest rather than its raw bytes: subtle.ConstantTimeCompare returns early when the
// lengths differ, which would leak the expected token's length through timing. Hashing
// both sides to 32 bytes keeps the comparison constant-time regardless of the supplied
// length, and SHA-256's preimage resistance means comparing digests does not weaken it.
func withBearerAuth(token string, h http.Handler) http.Handler {
	if token == "" {
		return h
	}
	wantHash := sha256.Sum256([]byte(token))
	const prefix = "Bearer "
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if len(auth) < len(prefix) || !strings.EqualFold(auth[:len(prefix)], prefix) {
			w.Header().Set("WWW-Authenticate", "Bearer")
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		gotHash := sha256.Sum256([]byte(auth[len(prefix):]))
		if subtle.ConstantTimeCompare(gotHash[:], wantHash[:]) != 1 {
			w.Header().Set("WWW-Authenticate", "Bearer")
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		h.ServeHTTP(w, r)
	})
}

// ServeHTTP runs the Streamable HTTP server on addr until ctx is cancelled, then
// shuts down gracefully so in-flight responses can drain. A non-empty token
// requires Authorization: Bearer <token> on every request; an empty token leaves
// HTTP mode unauthenticated.
func ServeHTTP(ctx context.Context, mgr *manager.Manager, addr, token string) error {
	srv := &http.Server{
		Addr:              addr,
		Handler:           HTTPHandler(mgr, token),
		ReadHeaderTimeout: 10 * time.Second,
	}
	// Derive a cancelable context so the shutdown goroutine cannot leak if
	// ListenAndServe returns on its own (for example, a bind failure).
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		<-ctx.Done()
		shutCtx, c := context.WithTimeout(context.Background(), 5*time.Second)
		defer c()
		// HTTP mode, so logging to stderr is safe (no stdio JSON-RPC stream). A
		// shutdown error (e.g. in-flight responses outlasting the 5s drain) is worth
		// surfacing rather than silently dropping.
		if err := srv.Shutdown(shutCtx); err != nil {
			log.Printf("http shutdown: %v", err)
		}
	}()
	err := srv.ListenAndServe()
	cancel() // unblock the shutdown goroutine when ListenAndServe returns first
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
