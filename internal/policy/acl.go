// The client ACL: the per-caller authorization table a protected instance
// loads at startup (design plans/write-capability-design.md section 4.2-2).
// The controlled launcher stages the file (write to the control plane, bind
// read-only into the control-plane namespace); the server only reads it. One
// row binds a caller identity to the SHA-256 of its bearer token and the
// maximum access level that identity may request; the per-request auth
// (internal/mcptools) resolves the presented token against this table and
// carries the caller id through to job ownership.
//
// The file format rules mirror the project manifest: a strict JSON object
// that refuses duplicate keys, unknown fields and wrong shapes, because the
// table is deployment-owned configuration the startup gate is meant to
// verify, not data to guess at.
package policy

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
)

// ClientACLVersion is the only ACL contract version this build understands.
const ClientACLVersion = 1

// callerIDPattern bounds a caller id like a project id: characters the
// server can bake into job records and logs without quoting surprises.
var callerIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// tokenHashPattern is the token row shape: 64 lowercase hex characters (the
// SHA-256 of the bearer token, never the token itself).
var tokenHashPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// aclFields are the required top-level fields of the ACL object.
var aclFields = []string{"schema_version", "callers"}

// callerFields are the fields of one caller row.
var callerFields = []string{"caller_id", "token_sha256", "max_access", "read_all"}

// CallerACL is one caller row: an identity, its token digest and the access
// ceiling that identity may request. ReadAll grants the cross-caller
// read-only projection (design section 4.5): with it, the caller may read
// other callers' job states through a side-effect-free projection, but never
// continue, replay or cancel them.
type CallerACL struct {
	// CallerID is the deployment-assigned caller identity; it becomes the
	// job's ownership record and is never derived from the token.
	CallerID string `json:"caller_id"`
	// TokenSHA256 is the lowercase hex SHA-256 of this caller's bearer
	// token. The file carries no plaintext tokens.
	TokenSHA256 string `json:"token_sha256"`
	// MaxAccess is the access ceiling for this caller.
	MaxAccess AccessLevel `json:"max_access"`
	// ReadAll grants the cross-caller read-only projection.
	ReadAll bool `json:"read_all"`
}

// ClientACL is the decoded, validated caller table.
type ClientACL struct {
	// SchemaVersion must be ClientACLVersion.
	SchemaVersion int `json:"schema_version"`
	// Callers holds one row per authorized caller. The loader refuses
	// duplicate token digests and duplicated caller ids outright.
	Callers []CallerACL `json:"callers"`
}

// TokenCaller resolves a presented token digest to its caller row. It is a
// linear scan on purpose: the table is a deployment artifact sized in the
// tens, and the order the operator wrote is the order to check.
func (a *ClientACL) TokenCaller(tokenSHA256 string) (CallerACL, bool) {
	for _, row := range a.Callers {
		if row.TokenSHA256 == tokenSHA256 {
			return row, true
		}
	}
	return CallerACL{}, false
}

// LoadClientACL reads and validates the caller table at path. Every failure
// is fail-closed like the manifest loader's: the caller must treat an error
// as a startup failure.
func LoadClientACL(path string) (ClientACL, error) {
	if path == "" {
		return ClientACL{}, fmt.Errorf("client ACL path is empty")
	}
	if !filepath.IsAbs(path) {
		return ClientACL{}, fmt.Errorf("client ACL path %q is not absolute", path)
	}
	info, err := os.Stat(path)
	if err != nil {
		return ClientACL{}, fmt.Errorf("read client ACL %s: %w", path, err)
	}
	if info.IsDir() {
		return ClientACL{}, fmt.Errorf("client ACL %s is a directory", path)
	}
	// Same ownership rule as the manifest: the table authorizes callers, so
	// a group- or world-writable file is refuse, not warn (POSIX-only; see
	// LoadProjectManifest for the Windows note).
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o022 != 0 {
		return ClientACL{}, fmt.Errorf("client ACL %s is group- or world-writable (%s); the deployment must write it 0440 or tighter", path, info.Mode().Perm())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return ClientACL{}, fmt.Errorf("read client ACL %s: %w", path, err)
	}
	fields, err := decodeStrictObject(data)
	if err != nil {
		return ClientACL{}, fmt.Errorf("client ACL %s is not a strict JSON object: %w", path, err)
	}
	known := make(map[string]bool, len(aclFields))
	for _, name := range aclFields {
		known[name] = true
		if _, ok := fields[name]; !ok {
			return ClientACL{}, fmt.Errorf("client ACL %s is missing the required field %q", path, name)
		}
	}
	for name := range fields {
		if !known[name] {
			return ClientACL{}, fmt.Errorf("client ACL %s has unknown field %q; the schema allows only: %s", path, name, strings.Join(aclFields, ", "))
		}
	}
	var acl ClientACL
	if err := json.Unmarshal(data, &acl); err != nil {
		return ClientACL{}, fmt.Errorf("client ACL %s: %w", path, err)
	}
	if acl.SchemaVersion != ClientACLVersion {
		return ClientACL{}, fmt.Errorf("client ACL %s has schema_version %d; this build understands version %d", path, acl.SchemaVersion, ClientACLVersion)
	}
	if len(acl.Callers) == 0 {
		return ClientACL{}, fmt.Errorf("client ACL %s carries no caller rows; an empty table would authorize nobody", path)
	}
	tokens := make(map[string]string, len(acl.Callers))
	ids := make(map[string]string, len(acl.Callers))
	for i, row := range acl.Callers {
		if !callerIDPattern.MatchString(row.CallerID) {
			return ClientACL{}, fmt.Errorf("client ACL %s row %d has caller_id %q; want 1-64 characters of lowercase letters, digits, dot, dash or underscore, starting with a letter or digit", path, i, row.CallerID)
		}
		if !tokenHashPattern.MatchString(row.TokenSHA256) {
			return ClientACL{}, fmt.Errorf("client ACL %s row %d (%s) has token_sha256 %q; want 64 lowercase hex characters", path, i, row.CallerID, row.TokenSHA256)
		}
		if _, err := ParseAccessLevel(string(row.MaxAccess)); err != nil {
			return ClientACL{}, fmt.Errorf("client ACL %s row %d (%s) has max_access %q; %v", path, i, row.CallerID, string(row.MaxAccess), err)
		}
		if prev, dup := tokens[row.TokenSHA256]; dup {
			return ClientACL{}, fmt.Errorf("client ACL %s rows %s and %s share one token digest; a token identifies exactly one caller", path, prev, row.CallerID)
		}
		tokens[row.TokenSHA256] = row.CallerID
		if prev, dup := ids[row.CallerID]; dup {
			// Same id twice is ambiguous even with different tokens: the
			// ownership records would have two ceiling candidates for one
			// identity.
			return ClientACL{}, fmt.Errorf("client ACL %s repeats caller_id %q (rows %s and %s); one identity, one row", path, row.CallerID, prev, row.CallerID)
		}
		ids[row.CallerID] = row.CallerID
	}
	return acl, nil
}
