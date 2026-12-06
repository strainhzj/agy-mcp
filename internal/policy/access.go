// Access levels for a protected instance: the per-call capability a caller
// asks for, the ceiling the deployment grants, and the maximum a caller's
// token carries. The three-way minimum (design plans/write-capability-design.md
// section 3.2) decides what a job may do; everything below keeps that rule in
// one place so the manifest, the ACL and the request path cannot drift on what
// "workspace-write" means.
package policy

import (
	"fmt"
	"strings"
)

// AccessLevel is one of the three capability tiers a protected instance can
// serve. The zero-ish empty string is not a level: requests that omit access
// resolve to AccessReadOnly (fail-safe default, section 1.3 invariant 1), and
// the parse refuses anything the three constants do not spell exactly.
type AccessLevel string

const (
	// AccessReadOnly is the default tier: the served tree and its Git
	// metadata are kernel-read-only for the job.
	AccessReadOnly AccessLevel = "read-only"
	// AccessWorkspaceWrite grants a writable served tree for one job.
	AccessWorkspaceWrite AccessLevel = "workspace-write"
	// AccessOps is workspace-write plus the per-job ops socket (W3).
	AccessOps AccessLevel = "ops"
)

// ParseAccessLevel parses one access-level spelling. The empty string is not
// a level here: callers that omit access pass AccessReadOnly explicitly after
// their own defaulting, so a typo like "readonly" cannot silently become the
// default.
func ParseAccessLevel(raw string) (AccessLevel, error) {
	switch AccessLevel(raw) {
	case AccessReadOnly, AccessWorkspaceWrite, AccessOps:
		return AccessLevel(raw), nil
	case "":
		return "", fmt.Errorf("access level is empty; want one of: %s", accessLevelNames())
	default:
		return "", fmt.Errorf("access level %q is not one of: %s", raw, accessLevelNames())
	}
}

// accessLevelNames is the closed spelling set, for error messages.
func accessLevelNames() string {
	return strings.Join([]string{
		string(AccessReadOnly),
		string(AccessWorkspaceWrite),
		string(AccessOps),
	}, ", ")
}

// rank orders the tiers so the minimum rule is one comparison per bound.
func (a AccessLevel) rank() int {
	switch a {
	case AccessReadOnly:
		return 0
	case AccessWorkspaceWrite:
		return 1
	case AccessOps:
		return 2
	}
	return -1
}

// ACLCallerMax resolves one caller's maximum access level from the loaded
// table. An unknown caller ranks below read-only: CheckAccessLevel refuses
// the pair, which is the fail-closed direction (an unlisted caller must not
// inherit any tier). A policy without a table reads as the read-only bound,
// the v1 single-token shape.
func (p Policy) ACLCallerMax(callerID string) AccessLevel {
	if p.ClientACL == nil {
		return AccessReadOnly
	}
	for _, row := range p.ClientACL.Callers {
		if row.CallerID == callerID {
			return row.MaxAccess
		}
	}
	return ""
}

// CheckAccessLevel resolves one call's access against the two static bounds:
// the deployment's ceiling (the manifest's access_ceiling) and the caller's
// per-token maximum (the ACL row). The empty request resolves to the
// read-only default before any bound is applied, so an omitted field and an
// explicit "read-only" are indistinguishable downstream. The result is never
// above either bound.
func CheckAccessLevel(raw string, ceiling, callerMax AccessLevel) (AccessLevel, error) {
	requested := AccessReadOnly
	if raw != "" {
		parsed, err := ParseAccessLevel(raw)
		if err != nil {
			return "", err
		}
		requested = parsed
	}
	if ceiling.rank() < 0 || callerMax.rank() < 0 {
		return "", fmt.Errorf("access bounds are not parsed levels (ceiling %q, caller max %q)", string(ceiling), string(callerMax))
	}
	limit := ceiling
	if callerMax.rank() < limit.rank() {
		limit = callerMax
	}
	if requested.rank() > limit.rank() {
		return "", fmt.Errorf("requested access %q exceeds the effective ceiling %q (manifest access_ceiling %q, caller max %q)", string(requested), string(limit), string(ceiling), string(callerMax))
	}
	return requested, nil
}
