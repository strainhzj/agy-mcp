// Policy configuration plumbing: the AGY_MCP_* environment variables that
// build a policy.Policy, the pi profile requirements, and the child-process
// environment sanitizer. Resolve in config.go calls resolvePolicy; everything
// here is private to the package except the exported constants and
// SanitizeEnv, which the doctor and the process-spawning packages share.
package config

import (
	"fmt"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/tphakala/agy-mcp/v2/internal/jobstore"
	"github.com/tphakala/agy-mcp/v2/internal/policy"
)

// Policy and deployment-identity environment variables. Like the constants in
// config.go, they are exported so the doctor command names the same identifier
// config reads the setting from.
const (
	// EnvProfile selects a protected deployment profile ("pi"). Empty keeps
	// upstream behavior.
	EnvProfile = "AGY_MCP_PROFILE"
	// EnvAllowedRoots is a list-separator-separated list of absolute directory
	// roots every requested cwd and dir must resolve under.
	EnvAllowedRoots = "AGY_MCP_ALLOWED_ROOTS"
	// EnvDefaultCwd is the working directory used when a caller omits cwd.
	EnvDefaultCwd = "AGY_MCP_DEFAULT_CWD"
	// EnvForceSandbox passes --sandbox to agy on every run.
	EnvForceSandbox = "AGY_MCP_FORCE_SANDBOX"
	// EnvDisableSkipPermissions stops passing --dangerously-skip-permissions.
	EnvDisableSkipPermissions = "AGY_MCP_DISABLE_SKIP_PERMISSIONS"
	// EnvInlineJSONSchemaOnly restricts json_schema to inline JSON objects.
	EnvInlineJSONSchemaOnly = "AGY_MCP_INLINE_JSON_SCHEMA_ONLY"
	// EnvSessionPolicy is allow, managed-only or disabled.
	EnvSessionPolicy = "AGY_MCP_SESSION_POLICY"
	// EnvDisableContinueLatest refuses continue_latest=true.
	EnvDisableContinueLatest = "AGY_MCP_DISABLE_CONTINUE_LATEST"
	// EnvDisableAgentSelection refuses a non-empty agent parameter.
	EnvDisableAgentSelection = "AGY_MCP_DISABLE_AGENT_SELECTION"
	// EnvAllowedAgents is a comma-separated agent-name whitelist.
	EnvAllowedAgents = "AGY_MCP_ALLOWED_AGENTS"
	// EnvAllowedModes is a comma-separated client-mode whitelist used when a
	// writable protected instance opens the mode parameter.
	EnvAllowedModes = "AGY_MCP_ALLOWED_MODES"
	// EnvAllowedModels is a comma-separated model-id whitelist.
	EnvAllowedModels = "AGY_MCP_ALLOWED_MODELS"
	// EnvMaxTimeout caps a caller-supplied per-job timeout.
	EnvMaxTimeout = "AGY_MCP_MAX_TIMEOUT"
	// EnvMaxConcurrency caps concurrent jobs for the instance.
	EnvMaxConcurrency = "AGY_MCP_MAX_CONCURRENCY"
	// EnvRequireHTTPToken refuses an HTTP start with no bearer token.
	EnvRequireHTTPToken = "AGY_MCP_REQUIRE_HTTP_TOKEN"
	// EnvInstanceID is the deployment-assigned identity of this instance. It
	// never comes from a tool call; the protected deployment launcher sets it.
	EnvInstanceID = "AGY_MCP_INSTANCE_ID"
	// EnvProjectID is the deployment-assigned project this instance serves.
	EnvProjectID = "AGY_MCP_PROJECT_ID"
	// EnvSnapshotFingerprint is the optional deployment-side assertion of the
	// manifest's snapshot fingerprint; it cross-checks, never substitutes.
	EnvSnapshotFingerprint = "AGY_MCP_SNAPSHOT_FINGERPRINT"
	// EnvClientACL is the absolute path of the staged caller ACL table
	// (design section 4.2-2). Under the pi profile it is required when the
	// manifest grants any access above read-only (a writable instance cannot
	// resolve callers without the table) and must be unset-or-valid
	// otherwise, so a v1 read-only deployment keeps its single-token shape.
	EnvClientACL = "AGY_MCP_CLIENT_ACL"
	// EnvWorkspaceMinFree is the free-space threshold (bytes) the write
	// admission gate enforces on every host-backed writable source (design
	// sections 4.3 and 4.4-6). It is required under the pi profile when the
	// manifest grants any access above read-only; until it is set, write and
	// ops admissions refuse (fail-closed).
	EnvWorkspaceMinFree = "AGY_MCP_WORKSPACE_MIN_FREE"
	// EnvGitBin is the absolute trusted Git binary used by the export
	// pipeline. It is required for writable instances; the worker never
	// receives this control-plane path.
	EnvGitBin = "AGY_MCP_GIT_BIN"
	// EnvOpsIssuedFile is the monotonic manager-visible operations marker.
	EnvOpsIssuedFile = "AGY_MCP_OPS_ISSUED_FILE"
	// EnvOpsdSocket is the ctl Unix socket for the minimal ops daemon.
	EnvOpsdSocket = "AGY_MCP_OPSD_SOCKET"
	// EnvSyncWaitCap overrides the inline-wait ceiling for agy_run_sync and
	// agy_wait. It lives here (not with its reader in mcptools) so the doctor
	// can report how it resolved without an import cycle.
	EnvSyncWaitCap = "AGY_MCP_SYNC_WAIT_CAP"
	// EnvHTTPSessionTimeout is the idle timeout after which the HTTP transport
	// closes a session that has sent no request. Zero (unset) keeps the SDK's
	// upstream behavior, where idle sessions are never closed.
	EnvHTTPSessionTimeout = "AGY_MCP_HTTP_SESSION_TIMEOUT"
	// EnvHTTPMaxSessions caps the distinct MCP sessions a server will track.
	// Zero (unset) means unlimited. It requires a session timeout: without one
	// a cap can never be relaxed because idle sessions never leave.
	EnvHTTPMaxSessions = "AGY_MCP_HTTP_MAX_SESSIONS"
	// EnvHTTPMaxInflight caps the HTTP requests the server processes at once.
	// Zero (unset) means unlimited.
	EnvHTTPMaxInflight = "AGY_MCP_HTTP_MAX_INFLIGHT"
	// EnvHTTPRatePerSec caps authenticated requests per second with a token
	// bucket whose burst equals the rate. Zero (unset) means unlimited.
	EnvHTTPRatePerSec = "AGY_MCP_HTTP_RATE_PER_SEC"
	// EnvStateBudget bounds the job store's total size on disk, for example
	// "2GiB". Zero (unset) disables the budget.
	EnvStateBudget = "AGY_MCP_STATE_BUDGET"
	// EnvSessionTTL is how long a managed-only session handle stays
	// resolvable, independent of JobTTL. It is only valid together with
	// AGY_MCP_SESSION_POLICY=managed-only.
	EnvSessionTTL = "AGY_MCP_SESSION_TTL"
	// EnvProjectManifest is the absolute path of the project manifest a
	// protected instance loads. Required under the pi profile.
	EnvProjectManifest = "AGY_MCP_PROJECT_MANIFEST"
	// EnvHTTPAllowedHosts is the comma-separated HTTP Host header allowlist.
	// Required under the pi profile.
	EnvHTTPAllowedHosts = "AGY_MCP_HTTP_ALLOWED_HOSTS"
	// EnvDisableMode removes the mode parameter from the tool schema and
	// refuses any request carrying it. Snapshot/read-only pi instances force it
	// true; W1b writable instances may set it false with EnvAllowedModes.
	EnvDisableMode = "AGY_MCP_DISABLE_MODE"
	// EnvFixedMode is the value the server passes as agy's --mode. Empty (the
	// default) passes no --mode at all; a non-empty value must be on the
	// measured-mode whitelist or the start is refused.
	EnvFixedMode = "AGY_MCP_FIXED_MODE"

	// EnvModelDecision selects whether and how model selection consults the
	// decision service: off (default, upstream behavior), suggest (the
	// decision fills only an omitted model; a caller-pinned model wins) or
	// enforce (the decision always runs and may override the caller's model,
	// which becomes its first preference).
	EnvModelDecision = "AGY_MCP_MODEL_DECISION"
	// EnvModelDecisionOnFailure sets what a failed or unusable decision means:
	// degraded (default) falls back to the pre-decision model and records why
	// on the job, refuse fails the start.
	EnvModelDecisionOnFailure = "AGY_MCP_MODEL_DECISION_ON_FAILURE"
	// EnvDecisionEndpoint is the decision-service MCP endpoint (streamable
	// HTTP URL). Required when model decision is enabled.
	EnvDecisionEndpoint = "AGY_MCP_DECISION_ENDPOINT"
	// EnvDecisionTokenFile names a file whose trimmed contents are the bearer
	// token sent to the endpoint. The file is read per call, so rotation does
	// not need a restart. Optional: an endpoint without one sends no
	// Authorization header.
	EnvDecisionTokenFile = "AGY_MCP_DECISION_TOKEN_FILE"
	// EnvDecisionPolicyID is the policy every decide runs under; the service
	// has no default policy, so this is only optional in the sense that it
	// defaults to DefaultDecisionPolicyID.
	EnvDecisionPolicyID = "AGY_MCP_DECISION_POLICY_ID"
	// EnvDecisionScenario is the scenario id to decide in.
	EnvDecisionScenario = "AGY_MCP_DECISION_SCENARIO"
	// EnvDecisionTask is the task value sent on every decide; it gates which
	// catalog candidates are eligible.
	EnvDecisionTask = "AGY_MCP_DECISION_TASK"
	// EnvDecisionTimeout bounds a decide exchange: the whole catalog fetch
	// plus decide under one context, and each HTTP request within it.
	EnvDecisionTimeout = "AGY_MCP_DECISION_TIMEOUT"
)

// Decision modes and failure semantics (the values AGY_MCP_MODEL_DECISION
// and AGY_MCP_MODEL_DECISION_ON_FAILURE accept).
const (
	DecisionModeOff     = "off"
	DecisionModeSuggest = "suggest"
	DecisionModeEnforce = "enforce"

	DecisionOnFailureDegraded = "degraded"
	DecisionOnFailureRefuse   = "refuse"
)

// Defaults for the model decision settings. The policy id names the
// agy-dedicated policy: its catalog carries agy model ids, so a
// recommendation is directly runnable as --model, while the separate
// subscription-first policy keeps serving its own consumers untouched.
const (
	DefaultDecisionPolicyID = "agy-model-selection"
	DefaultDecisionScenario = "model_selection"
	DefaultDecisionTask     = "execute"
	DefaultDecisionTimeout  = 5 * time.Second
)

// decisionTasks is the closed set EnvDecisionTask accepts; it mirrors the
// scenario input schema's task enum.
var decisionTasks = map[string]bool{
	"plan": true, "review_code": true, "review_plan": true,
	"execute": true, "investigate": true,
}

// DefaultSyncWaitCap is the built-in inline-wait ceiling: below the ~120s
// per-call timeout common MCP clients impose, so the still-running result
// (carrying the job id) reaches the caller before the client abandons the
// call. mcptools clamps against ResolveSyncWaitCap, which returns this when
// EnvSyncWaitCap is unset or unparseable.
const DefaultSyncWaitCap = 90 * time.Second

// Defaults a protected profile applies when the corresponding limit is left
// unset. Upstream (no profile) every limit defaults to off, so none of these
// change an unprotected server's behavior.
const (
	DefaultHTTPSessionTimeout = 15 * time.Minute
	DefaultHTTPMaxSessions    = 16
	DefaultHTTPMaxInflight    = 8
	DefaultHTTPRatePerSec     = 20.0
	DefaultStateBudget        = int64(2) << 30 // 2 GiB
	DefaultSessionTTL         = 7 * 24 * time.Hour
)

// MeasuredFixedModes is the whitelist of agy --mode values this build will
// pass on the server's own authority.
//
// It is empty on purpose in this build. A fixed mode is a server-side
// decision about what agy is allowed to do, and the plan's T1 boundary note
// requires the value's effect on tool permissions and write gating to be
// measured before it enters a whitelist. EnvAllowedModes is a separate
// client-mode allowlist and cannot authorize a value as a fixed mode.
var MeasuredFixedModes []string

// HTTPGuard carries the resolved HTTP transport limits. The zero value means
// every limit is off, which is upstream behavior; an unset limit under a
// protected profile takes the profile default instead.
type HTTPGuard struct {
	// SessionTimeout closes an idle MCP session after this long. Zero keeps
	// the SDK default (idle sessions are never closed).
	SessionTimeout time.Duration
	// MaxSessions caps the distinct MCP sessions the server tracks; it
	// requires SessionTimeout, because only a timeout ever retires a session.
	MaxSessions int
	// MaxInflight caps requests the server processes concurrently.
	MaxInflight int
	// RatePerSec caps authenticated requests per second (token bucket, burst
	// equal to the rate). Zero disables rate limiting.
	RatePerSec float64
}

// Limited reports whether any limit is active, so the HTTP layer can skip the
// guard middleware entirely for an unrestricted server.
func (g HTTPGuard) Limited() bool {
	return g.SessionTimeout > 0 || g.MaxSessions > 0 || g.MaxInflight > 0 || g.RatePerSec > 0
}

// ResolveSyncWaitCap resolves the effective inline-wait ceiling from getenv.
// An unparseable or non-positive value silently falls back to the default,
// matching the reader's historical behavior; the doctor reports which of the
// two applied.
func ResolveSyncWaitCap(getenv func(string) string) time.Duration {
	if v := getenv(EnvSyncWaitCap); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			return d
		}
	}
	return DefaultSyncWaitCap
}

// boolValues are the accepted spellings of a boolean policy variable, mapped
// to their value. Anything else is a startup error rather than a silent
// guess, because these switches change what the server enforces.
var boolValues = map[string]bool{
	"1": true, "t": true, "true": true, "yes": true, "on": true,
	"0": false, "f": false, "false": false, "no": false, "off": false,
}

// lookupBool parses one boolean variable. An unset variable leaves def; a set
// variable must parse (case-insensitively) or the server refuses to start.
// The second return distinguishes "unset" from "explicitly set", which the
// pi profile conflict checks need.
func lookupBool(name string) (value, set bool, err error) {
	raw, ok := os.LookupEnv(name)
	if !ok {
		return false, false, nil
	}
	v, known := boolValues[strings.ToLower(strings.TrimSpace(raw))]
	if !known {
		return false, true, fmt.Errorf("%s %q: want a boolean (%s)", name, raw, "1/t/true/yes/on or 0/f/false/no/off")
	}
	return v, true, nil
}

// splitPaths splits a list-separator-separated variable into trimmed absolute
// path entries. Empty entries are refused: a trailing separator or a doubled
// one is a typo, and silently dropping it would widen or narrow the allowlist
// without the operator noticing.
func splitPaths(name, raw string) ([]string, error) {
	var out []string
	for part := range strings.SplitSeq(raw, string(filepath.ListSeparator)) {
		part = strings.TrimSpace(part)
		if part == "" {
			return nil, fmt.Errorf("%s contains an empty entry (check for doubled or trailing %q)", name, string(filepath.ListSeparator))
		}
		out = append(out, part)
	}
	return out, nil
}

// splitList splits a comma-separated whitelist into trimmed entries, refusing
// empty ones for the same reason splitPaths refuses them.
func splitList(name, raw string) ([]string, error) {
	var out []string
	for part := range strings.SplitSeq(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			return nil, fmt.Errorf("%s contains an empty entry (check for doubled or trailing commas)", name)
		}
		out = append(out, part)
	}
	return out, nil
}

// DecisionConfig is the resolved model-decision routing configuration (see
// the Env constants above). The zero value is disabled upstream behavior.
type DecisionConfig struct {
	Mode      string // off | suggest | enforce
	OnFailure string // degraded | refuse
	Endpoint  string // decision-service MCP endpoint URL
	TokenFile string // bearer-token file, read per call; empty sends no header
	PolicyID  string
	Scenario  string
	Task      string
	Timeout   time.Duration
}

// Enabled reports whether runs consult the decision service.
func (d DecisionConfig) Enabled() bool {
	return d.Mode == DecisionModeSuggest || d.Mode == DecisionModeEnforce
}

// RefuseOnFailure reports whether an unusable decision fails the start
// rather than falling back to the pre-decision model.
func (d DecisionConfig) RefuseOnFailure() bool {
	return d.OnFailure == DecisionOnFailureRefuse
}

// resolveDecisionConfig populates c.Decision from the environment. Like the
// quota settings, an explicit setting is a claim about one specific endpoint,
// so a bad value refuses the startup instead of silently changing which runs
// consult which policy.
func resolveDecisionConfig(c *Config) error {
	d := &c.Decision
	d.Mode = os.Getenv(EnvModelDecision)
	if d.Mode == "" {
		d.Mode = DecisionModeOff
	}
	switch d.Mode {
	case DecisionModeOff, DecisionModeSuggest, DecisionModeEnforce:
	default:
		return fmt.Errorf("%s %q: want %q, %q or %q", EnvModelDecision, d.Mode, DecisionModeOff, DecisionModeSuggest, DecisionModeEnforce)
	}
	d.OnFailure = os.Getenv(EnvModelDecisionOnFailure)
	if d.OnFailure == "" {
		d.OnFailure = DecisionOnFailureDegraded
	}
	switch d.OnFailure {
	case DecisionOnFailureDegraded, DecisionOnFailureRefuse:
	default:
		return fmt.Errorf("%s %q: want %q or %q", EnvModelDecisionOnFailure, d.OnFailure, DecisionOnFailureDegraded, DecisionOnFailureRefuse)
	}
	if !d.Enabled() {
		return nil
	}
	d.Endpoint = os.Getenv(EnvDecisionEndpoint)
	if d.Endpoint == "" {
		return fmt.Errorf("%s=%s requires %s", EnvModelDecision, d.Mode, EnvDecisionEndpoint)
	}
	u, err := url.Parse(d.Endpoint)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("%s %q: want an http(s) URL", EnvDecisionEndpoint, d.Endpoint)
	}
	if u.User != nil {
		// Credentials in the endpoint would flow into error strings the
		// caller-facing surfaces carry; the token file is the credential
		// channel.
		return fmt.Errorf("%s must not carry userinfo; use %s", EnvDecisionEndpoint, EnvDecisionTokenFile)
	}
	d.TokenFile = os.Getenv(EnvDecisionTokenFile)
	d.PolicyID = os.Getenv(EnvDecisionPolicyID)
	if d.PolicyID == "" {
		d.PolicyID = DefaultDecisionPolicyID
	}
	d.Scenario = os.Getenv(EnvDecisionScenario)
	if d.Scenario == "" {
		d.Scenario = DefaultDecisionScenario
	}
	d.Task = os.Getenv(EnvDecisionTask)
	if d.Task == "" {
		d.Task = DefaultDecisionTask
	}
	if !decisionTasks[d.Task] {
		return fmt.Errorf("%s %q: unknown task (the scenario accepts plan, review_code, review_plan, execute, investigate)", EnvDecisionTask, d.Task)
	}
	if raw := os.Getenv(EnvDecisionTimeout); raw != "" {
		v, err := time.ParseDuration(raw)
		if err != nil || v <= 0 {
			return fmt.Errorf("%s %q: want a positive duration", EnvDecisionTimeout, raw)
		}
		d.Timeout = v
	} else {
		d.Timeout = DefaultDecisionTimeout
	}
	return nil
}

// profileRule is one pi-profile variable requirement: under the profile the
// variable must be unset (taking the profile default) or explicitly set to
// the required value. An explicit conflicting value is a configuration
// conflict the startup refuses, never a silent override.
type profileRule struct {
	name     string
	required bool
}

// resolvePolicy populates c.Policy, c.ProjectID and c.InstanceID from the
// environment and validates the result. Every failure is a startup failure.
//
// Under the pi profile the required settings have no defaults beyond the
// profile's own: the instance must be told its project root, its default
// working directory, its timeout budget, its identity, and a dedicated state
// directory. Missing or conflicting settings refuse the start rather than
// degrading into a half-protected server.
func resolvePolicy(c *Config) error {
	p := &c.Policy
	if v := os.Getenv(EnvProfile); v != "" {
		if v != policy.ProfilePi {
			return fmt.Errorf("%s %q: want %q or unset", EnvProfile, v, policy.ProfilePi)
		}
		p.Profile = v
	}
	var err error
	if err := resolvePolicySwitches(p); err != nil {
		return err
	}
	if raw := os.Getenv(EnvFixedMode); raw != "" {
		p.Mode.FixedMode = raw
	}
	// Fixed modes keep the measured build-time whitelist everywhere. The
	// caller-mode whitelist is applied later to ClientAllowedModes, after the
	// manifest has identified a writable protected workspace, so it cannot
	// change v1 or read-only behavior or authorize a fixed mode.
	p.Mode.AllowedModes = MeasuredFixedModes
	if p.AllowedHosts, err = resolveAllowedHosts(); err != nil {
		return err
	}
	if raw := os.Getenv(EnvAllowedRoots); raw != "" {
		if p.AllowedRoots, err = splitPaths(EnvAllowedRoots, raw); err != nil {
			return err
		}
	}
	if raw := os.Getenv(EnvAllowedAgents); raw != "" {
		if p.AllowedAgents, err = splitList(EnvAllowedAgents, raw); err != nil {
			return err
		}
	}
	if raw := os.Getenv(EnvAllowedModels); raw != "" {
		if p.AllowedModels, err = splitList(EnvAllowedModels, raw); err != nil {
			return err
		}
	}
	p.DefaultCwd = os.Getenv(EnvDefaultCwd)
	if raw, ok := os.LookupEnv(EnvSessionPolicy); ok {
		if raw == "" {
			return fmt.Errorf("%s is set but empty; want allow, managed-only or disabled", EnvSessionPolicy)
		}
		p.SessionPolicy = policy.SessionPolicy(raw)
		if p.SessionPolicy == policy.SessionPolicyManagedOnly && !p.Protected() {
			return fmt.Errorf("%s=%s requires profile %s: handles are bound to a deployment's project, instance and snapshot version", EnvSessionPolicy, policy.SessionPolicyManagedOnly, policy.ProfilePi)
		}
	}
	if raw, ok := os.LookupEnv(EnvMaxTimeout); ok {
		d, err := resolveMaxTimeout(raw)
		if err != nil {
			return err
		}
		p.MaxTimeout = d
	}
	if c.InstanceID, err = requiredIdentity(EnvInstanceID); err != nil {
		return err
	}
	if c.ProjectID, err = requiredIdentity(EnvProjectID); err != nil {
		return err
	}
	if c.SessionTTL, err = resolveSessionTTL(p); err != nil {
		return err
	}
	if c.HTTPGuard, err = resolveHTTPGuard(p); err != nil {
		return err
	}
	if c.StateBudgetBytes, err = resolveStateBudget(p); err != nil {
		return err
	}
	// Upstream keeps the silent fallback to the built-in ceiling; the strict
	// fail-closed resolution is part of the pi profile's explicit
	// client-timeout budget (docs §4.2). SyncWaitCapSet stays false on the
	// lenient path: nothing downstream may treat the fallback as operator
	// input.
	if p.Protected() {
		if c.SyncWaitCap, c.SyncWaitCapSet, err = resolveSyncWaitCapStrict(); err != nil {
			return err
		}
	} else {
		c.SyncWaitCap = ResolveSyncWaitCap(os.Getenv)
	}

	if p.Protected() {
		if err := loadProjectManifest(c); err != nil {
			return err
		}
		if err := resolveCallerACL(c); err != nil {
			return err
		}
		if err := resolveWorkspaceMinFree(c); err != nil {
			return err
		}
		if err := applyProfileRequirements(c); err != nil {
			return err
		}
	}
	return p.ValidateAndNormalize()
}

// resolveMaxTimeout parses AGY_MCP_MAX_TIMEOUT. An unset variable leaves the
// zero (no cap); set-but-empty is refused like the other policy variables; an
// explicit zero is a configuration error, not "no limit", because a silent
// read as "unset" would re-enable the upstream 24h ceiling while the operator
// believes a cap is active. The >24h ceiling is checked in
// ValidateAndNormalize.
func resolveMaxTimeout(raw string) (time.Duration, error) {
	if raw == "" {
		return 0, fmt.Errorf("%s is set but empty; want a positive Go duration (0 < d <= 24h) or unset", EnvMaxTimeout)
	}
	d, perr := time.ParseDuration(raw)
	if perr != nil {
		return 0, fmt.Errorf("%s %q: %w", EnvMaxTimeout, raw, perr)
	}
	if d <= 0 {
		return 0, fmt.Errorf("%s %q: want a positive duration (0 < d <= 24h) or unset", EnvMaxTimeout, raw)
	}
	return d, nil
}

// resolvePolicySwitches reads the boolean policy switches. Each one is set-
// or-unset with a validated value; a set-but-unparseable value is a startup
// error rather than a silent guess, because these switches change what the
// server enforces. Split out of resolvePolicy to keep that function's
// complexity capped: the switches share one shape and none of them interact.
func resolvePolicySwitches(p *policy.Policy) error {
	var err error
	if p.ForceSandbox, _, err = lookupBool(EnvForceSandbox); err != nil {
		return err
	}
	if p.DisableSkipPermissions, _, err = lookupBool(EnvDisableSkipPermissions); err != nil {
		return err
	}
	if p.InlineJSONSchemaOnly, _, err = lookupBool(EnvInlineJSONSchemaOnly); err != nil {
		return err
	}
	if p.DisableContinueLatest, _, err = lookupBool(EnvDisableContinueLatest); err != nil {
		return err
	}
	if p.DisableAgentSelection, _, err = lookupBool(EnvDisableAgentSelection); err != nil {
		return err
	}
	if p.RequireHTTPToken, _, err = lookupBool(EnvRequireHTTPToken); err != nil {
		return err
	}
	if p.Mode.DisableClientMode, _, err = lookupBool(EnvDisableMode); err != nil {
		return err
	}
	return nil
}

// resolveAllowedHosts parses AGY_MCP_HTTP_ALLOWED_HOSTS. It is split out of
// resolvePolicy because that function's complexity is capped: each new
// policy variable goes through the same read-and-validate shape, and keeping
// the whitelist in its own helper keeps the main resolver readable.
func resolveAllowedHosts() ([]string, error) {
	raw := os.Getenv(EnvHTTPAllowedHosts)
	if raw == "" {
		return nil, nil
	}
	return splitList(EnvHTTPAllowedHosts, raw)
}

// resolveSessionTTL resolves the managed-only handle expiry. It is only
// valid together with the managed-only session policy: anywhere else an unset
// variable stays zero and a set one is refused, so a typo cannot silently
// attach an expiry to a policy that has no handles.
func resolveSessionTTL(p *policy.Policy) (time.Duration, error) {
	raw, set := os.LookupEnv(EnvSessionTTL)
	if !set || raw == "" {
		if p.SessionPolicy == policy.SessionPolicyManagedOnly {
			return DefaultSessionTTL, nil
		}
		return 0, nil
	}
	if p.SessionPolicy != policy.SessionPolicyManagedOnly {
		return 0, fmt.Errorf("%s is only valid together with %s=%s", EnvSessionTTL, EnvSessionPolicy, policy.SessionPolicyManagedOnly)
	}
	d, perr := time.ParseDuration(raw)
	if perr != nil {
		return 0, fmt.Errorf("%s %q: %w", EnvSessionTTL, raw, perr)
	}
	if d <= 0 {
		return 0, fmt.Errorf("%s %q: want a positive duration or unset", EnvSessionTTL, raw)
	}
	return d, nil
}

// resolveHTTPGuard resolves the HTTP transport limits. An unset limit is off
// upstream and takes the profile default under a protected profile; a set
// limit must be positive, because an explicit zero would read as "off" to an
// operator who believes a cap is active (the same reading MAX_TIMEOUT refuses).
func resolveHTTPGuard(p *policy.Policy) (HTTPGuard, error) {
	var g HTTPGuard
	var err error
	if g.SessionTimeout, _, err = lookupPositiveDuration(EnvHTTPSessionTimeout); err != nil {
		return g, err
	}
	if g.MaxSessions, _, err = lookupPositiveInt(EnvHTTPMaxSessions); err != nil {
		return g, err
	}
	if g.MaxInflight, _, err = lookupPositiveInt(EnvHTTPMaxInflight); err != nil {
		return g, err
	}
	if g.RatePerSec, _, err = lookupPositiveFloat(EnvHTTPRatePerSec); err != nil {
		return g, err
	}
	if p.Protected() {
		if g.SessionTimeout == 0 {
			g.SessionTimeout = DefaultHTTPSessionTimeout
		}
		if g.MaxSessions == 0 {
			g.MaxSessions = DefaultHTTPMaxSessions
		}
		if g.MaxInflight == 0 {
			g.MaxInflight = DefaultHTTPMaxInflight
		}
		if g.RatePerSec == 0 {
			g.RatePerSec = DefaultHTTPRatePerSec
		}
	}
	if g.MaxSessions > 0 && g.SessionTimeout <= 0 {
		return g, fmt.Errorf("%s requires %s: without an idle timeout a session is never retired, so the cap could only ever tighten", EnvHTTPMaxSessions, EnvHTTPSessionTimeout)
	}
	return g, nil
}

// resolveStateBudget resolves the job store's disk budget. Unset is off
// upstream and takes the profile default under a protected profile; an
// explicit value must parse and be positive.
func resolveStateBudget(p *policy.Policy) (int64, error) {
	raw, set := os.LookupEnv(EnvStateBudget)
	if !set || raw == "" {
		if p.Protected() {
			return DefaultStateBudget, nil
		}
		return 0, nil
	}
	n, err := parseByteSize(EnvStateBudget, raw)
	if err != nil {
		return 0, err
	}
	return n, nil
}

// byteSizeUnits are the accepted binary size suffixes for AGY_MCP_STATE_BUDGET,
// longest first so "KiB" is never read as "B".
var byteSizeUnits = []struct {
	suffix string
	mult   int64
}{
	{"tib", 1 << 40}, {"gib", 1 << 30}, {"mib", 1 << 20}, {"kib", 1 << 10}, {"b", 1},
}

// parseByteSize parses a byte count like "512MiB", "2GiB" or a bare integer
// (bytes). A zero or negative value is a configuration error, not "off": the
// way to disable the budget is to leave the variable unset.
func parseByteSize(name, raw string) (int64, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	for _, u := range byteSizeUnits {
		if !strings.HasSuffix(s, u.suffix) {
			continue
		}
		num := strings.TrimSpace(strings.TrimSuffix(s, u.suffix))
		if num == "" {
			break
		}
		f, perr := strconv.ParseFloat(num, 64)
		if perr != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			break
		}
		n := int64(f * float64(u.mult))
		if n <= 0 || f <= 0 {
			return 0, fmt.Errorf("%s %q: want a positive byte count (for example 512MiB or 2GiB) or unset", name, raw)
		}
		return n, nil
	}
	// No usable suffix: a bare integer counts as bytes, and anything else is
	// the grammar error. NaN and the infinities parse as floats but must not
	// become the budget: int64 conversion is platform-defined for them and
	// every useful value lands on "budget disabled".
	if f, perr := strconv.ParseFloat(s, 64); perr == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
		if f <= 0 {
			return 0, fmt.Errorf("%s %q: want a positive byte count (for example 512MiB or 2GiB) or unset", name, raw)
		}
		return int64(f), nil
	}
	return 0, fmt.Errorf("%s %q: want a byte count with a B, KiB, MiB, GiB or TiB suffix (for example 512MiB or 2GiB), or unset", name, raw)
}

// lookupPositiveDuration parses one duration variable that must be positive
// when set. An unset variable returns (0, false, nil).
func lookupPositiveDuration(name string) (d time.Duration, set bool, err error) {
	raw, ok := os.LookupEnv(name)
	if !ok || raw == "" {
		return 0, false, nil
	}
	d, perr := time.ParseDuration(raw)
	if perr != nil {
		return 0, true, fmt.Errorf("%s %q: %w", name, raw, perr)
	}
	if d <= 0 {
		return 0, true, fmt.Errorf("%s %q: want a positive duration or unset", name, raw)
	}
	return d, true, nil
}

// lookupPositiveInt parses one integer variable that must be positive when set.
func lookupPositiveInt(name string) (n int, set bool, err error) {
	raw, ok := os.LookupEnv(name)
	if !ok || raw == "" {
		return 0, false, nil
	}
	var perr error
	n, perr = strconv.Atoi(strings.TrimSpace(raw))
	if perr != nil {
		return 0, true, fmt.Errorf("%s %q: %w", name, raw, perr)
	}
	if n <= 0 {
		return 0, true, fmt.Errorf("%s %q: want a positive integer or unset", name, raw)
	}
	return n, true, nil
}

// lookupPositiveFloat parses one float variable that must be positive when set.
func lookupPositiveFloat(name string) (f float64, set bool, err error) {
	raw, ok := os.LookupEnv(name)
	if !ok || raw == "" {
		return 0, false, nil
	}
	var perr error
	f, perr = strconv.ParseFloat(strings.TrimSpace(raw), 64)
	if perr != nil {
		return 0, true, fmt.Errorf("%s %q: want a positive number or unset", name, raw)
	}
	if f <= 0 {
		return 0, true, fmt.Errorf("%s %q: want a positive number or unset", name, raw)
	}
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, true, fmt.Errorf("%s %q: want a finite positive number or unset", name, raw)
	}
	return f, true, nil
}

// requiredIdentity reads a deployment-assigned identity. It is optional
// upstream (empty is fine and means no protected deployment) and required
// under the pi profile, which applyProfileRequirements checks separately, so
// this only rejects a set-but-empty value.
func requiredIdentity(name string) (string, error) {
	raw := os.Getenv(name)
	if raw == "" {
		if _, set := os.LookupEnv(name); set {
			return "", fmt.Errorf("%s is set but empty", name)
		}
	}
	return raw, nil
}

// loadProjectManifest reads the project manifest a protected instance
// declares and copies its deployment-assigned values onto the policy.
//
// The manifest is the only source of the snapshot root the /workspace mapping
// uses and of the project identity the ownership records carry, so a missing
// or invalid manifest is a startup failure, never a fallback to a guessed
// root. The state-directory overlap checks live here (rather than in
// policy.LoadProjectManifest) because this package owns the state directory.
func loadProjectManifest(c *Config) error {
	p := &c.Policy
	path := os.Getenv(EnvProjectManifest)
	if path == "" {
		return fmt.Errorf("%s is required under profile %s: the controlled launcher writes the project manifest before the server starts", EnvProjectManifest, policy.ProfilePi)
	}
	m, err := policy.LoadProjectManifest(path)
	if err != nil {
		return err
	}
	stateDir, stateErr := filepath.Abs(c.StateDir)
	if stateErr != nil {
		return fmt.Errorf("resolve %s %q: %w", EnvStateDir, c.StateDir, stateErr)
	}
	manifestDir := filepath.Dir(path)
	if withinDir(stateDir, manifestDir) {
		return fmt.Errorf("project manifest %s is inside the state directory %s; the manifest is deployment configuration, not job state, and keeping it out of the state dir stops the job-store budget and GC from accounting for it", path, stateDir)
	}
	snapshot, err := m.SnapshotRootCanonical()
	if err != nil {
		return fmt.Errorf("project manifest %s: %w", path, err)
	}
	if snapshot == stateDir || withinDir(stateDir, snapshot) || withinDir(snapshot, stateDir) {
		return fmt.Errorf("project manifest snapshot root %s overlaps the state directory %s; the read-only snapshot and the writable job store must be separate trees", snapshot, stateDir)
	}
	// Optional cross-checks: when the deployment asserts an identity or a
	// fingerprint, it must match the manifest exactly. Neither can substitute
	// for the manifest, which is the authoritative record.
	if c.ProjectID != "" && c.ProjectID != m.ProjectID {
		return fmt.Errorf("%s=%q does not match the project manifest's project_id %q", EnvProjectID, c.ProjectID, m.ProjectID)
	}
	if asserted := os.Getenv(EnvSnapshotFingerprint); asserted != "" && asserted != m.SnapshotFingerprint {
		return fmt.Errorf("%s=%q does not match the project manifest's snapshot_fingerprint %q", EnvSnapshotFingerprint, asserted, m.SnapshotFingerprint)
	}
	p.ProjectManifestPath = path
	p.ProjectID = m.ProjectID
	p.SnapshotFingerprint = m.SnapshotFingerprint
	p.SnapshotRoot = snapshot
	p.WorkerMount = m.WorkerMount
	p.WorkspaceKind = m.WorkspaceKind
	p.AccessCeiling = m.AccessCeiling
	p.WorkspaceEpoch = m.WorkspaceEpoch
	p.Mounts = m.Mounts
	if p.AccessCeiling != policy.AccessReadOnly {
		gitBin := os.Getenv(EnvGitBin)
		if !filepath.IsAbs(gitBin) {
			return fmt.Errorf("%s is required and must be an absolute path for a writable instance", EnvGitBin)
		}
		p.TrustedGitPath = gitBin
		marker := os.Getenv(EnvOpsIssuedFile)
		if !filepath.IsAbs(marker) {
			return fmt.Errorf("%s is required and must be absolute for a writable instance", EnvOpsIssuedFile)
		}
		p.OpsIssuedFile = marker
	}
	if m.AccessCeiling == policy.AccessOps {
		socket := os.Getenv(EnvOpsdSocket)
		if !filepath.IsAbs(socket) {
			return fmt.Errorf("%s is required and must be absolute for an ops-capable instance", EnvOpsdSocket)
		}
		p.OpsdSocket = socket
	} else if _, set := os.LookupEnv(EnvOpsdSocket); set {
		return fmt.Errorf("%s must be unset when the manifest ceiling is %q; RO/RW instances do not expose an ops socket", EnvOpsdSocket, string(m.AccessCeiling))
	}
	// The manifest's project identity is what the ownership records carry, so
	// the resolved Config mirrors it rather than keeping a second spelling.
	c.ProjectID = m.ProjectID
	c.SnapshotFingerprint = m.SnapshotFingerprint
	return nil
}

// resolveCallerACL loads the staged caller ACL table when the deployment
// requires one. The rule is the design's (section 4.2-2): a ceiling above
// read-only cannot resolve callers without the table (refuse the start),
// while a read-only instance may omit it so a v1 deployment keeps its
// single-token shape. A set-but-invalid path is always an error: the
// deployment named the table, so a broken one is a startup failure, not a
// silent downgrade to no ACL.
func resolveCallerACL(c *Config) error {
	p := &c.Policy
	path := os.Getenv(EnvClientACL)
	higherThanReadOnly := p.AccessCeiling != "" && p.AccessCeiling != policy.AccessReadOnly
	if path == "" {
		if higherThanReadOnly {
			return fmt.Errorf("%s is required under profile %s when the manifest grants access above read-only (ceiling %q): a writable instance must resolve callers to ownership records", EnvClientACL, policy.ProfilePi, string(p.AccessCeiling))
		}
		return nil
	}
	acl, err := policy.LoadClientACL(path)
	if err != nil {
		return err
	}
	p.ClientACL = &acl
	return nil
}

// resolveWorkspaceMinFree parses AGY_MCP_WORKSPACE_MIN_FREE (design sections
// 4.3 and 4.4-6). Under the pi profile it is required when the ceiling allows
// any write; until it is set the admission gate refuses write and ops jobs
// (fail-closed), because a missing threshold must not silently disable the
// flood gate on a writable source.
func resolveWorkspaceMinFree(c *Config) error {
	p := &c.Policy
	raw := os.Getenv(EnvWorkspaceMinFree)
	higherThanReadOnly := p.AccessCeiling != "" && p.AccessCeiling != policy.AccessReadOnly
	if raw == "" {
		if higherThanReadOnly {
			return fmt.Errorf("%s is required under profile %s when the manifest grants access above read-only (ceiling %q): the write admission gate refuses jobs until a threshold is set", EnvWorkspaceMinFree, policy.ProfilePi, string(p.AccessCeiling))
		}
		return nil
	}
	n, err := parseByteSize(EnvWorkspaceMinFree, raw)
	if err != nil {
		return err
	}
	if !higherThanReadOnly {
		return fmt.Errorf("%s=%q is set but the manifest grants no access above read-only (ceiling %q); unset it for a read-only instance", EnvWorkspaceMinFree, raw, string(p.AccessCeiling))
	}
	p.WorkspaceMinFreeBytes = n
	return nil
}

// withinDir reports whether path is dir itself or lies under it. Both must be
// absolute and canonical; a lexical prefix comparison would call
// "/state-evil" a child of "/state".
func withinDir(dir, path string) bool {
	if dir == path {
		return true
	}
	rel, err := filepath.Rel(dir, path)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

// resolveSyncWaitCapStrict resolves AGY_MCP_SYNC_WAIT_CAP for the strict path.
//
// Upstream, an unset or unparseable value silently falls back to the default
// (see ResolveSyncWaitCap), and that behavior is preserved for an unprotected
// server. Under the pi profile the ceiling is part of the client-timeout
// budget the plan requires to be explicit: a typo'd or missing value would
// otherwise land on 90s, which can exceed the client's own per-call timeout
// and lose the job_id that the still-running result carries. So the strict
// path reports whether the variable was set and refuses anything unparseable
// or non-positive; applyProfileRequirements turns "unset" into a startup
// failure under the profile.
func resolveSyncWaitCapStrict() (time.Duration, bool, error) {
	raw, set := os.LookupEnv(EnvSyncWaitCap)
	if !set || raw == "" {
		return DefaultSyncWaitCap, false, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		return 0, true, fmt.Errorf("%s %q: %w", EnvSyncWaitCap, raw, err)
	}
	if d <= 0 {
		return 0, true, fmt.Errorf("%s %q: want a positive Go duration", EnvSyncWaitCap, raw)
	}
	return d, true, nil
}

// applyProfileRequirements enforces the pi profile's fixed settings. Each
// rule is either taken as the profile default when unset, or, when set, must
// match the required value; a conflict refuses the start.
//
// The rules that need the state directory (its permissions) run after the
// directory itself has been checked for presence below, because a stat on a
// missing path reports nothing useful.
func applyProfileRequirements(c *Config) error {
	p := &c.Policy
	boolRules := []profileRule{
		{EnvForceSandbox, true},
		{EnvDisableSkipPermissions, false},
		{EnvDisableContinueLatest, true},
		{EnvRequireHTTPToken, true},
	}
	for _, rule := range boolRules {
		v, set, err := lookupBool(rule.name)
		if err != nil {
			return err
		}
		if !set {
			v = rule.required
		}
		if v != rule.required {
			return fmt.Errorf("%s=%v conflicts with profile %s, which requires %v", rule.name, v, policy.ProfilePi, rule.required)
		}
		switch rule.name {
		case EnvForceSandbox:
			p.ForceSandbox = v
		case EnvDisableSkipPermissions:
			p.DisableSkipPermissions = v
		case EnvDisableContinueLatest:
			p.DisableContinueLatest = v
		case EnvRequireHTTPToken:
			p.RequireHTTPToken = v
		}
	}

	// W1b parameter relaxation is available only to a protected writable
	// workspace. Snapshot and read-only instances keep the v1 refusal shape,
	// even when an operator sets one of these opt-out variables.
	writable := p.WritableParametersAllowed()
	if writable {
		if raw, set := os.LookupEnv(EnvAllowedModes); set {
			if raw == "" {
				return fmt.Errorf("%s is set but empty; want a comma-separated non-empty client-mode whitelist", EnvAllowedModes)
			}
			modes, err := splitList(EnvAllowedModes, raw)
			if err != nil {
				return err
			}
			p.Mode.ClientAllowedModes = modes
		}
	}
	inline, _, err := lookupBool(EnvInlineJSONSchemaOnly)
	if err != nil {
		return err
	}
	if inline && !writable {
		return fmt.Errorf("%s=true conflicts with profile %s for a non-writable workspace", EnvInlineJSONSchemaOnly, policy.ProfilePi)
	}
	p.InlineJSONSchemaOnly = inline

	modeDisabled, modeSet, err := lookupBool(EnvDisableMode)
	if err != nil {
		return err
	}
	if !modeSet {
		modeDisabled = true
	}
	if !modeDisabled {
		if !writable {
			return fmt.Errorf("%s=false conflicts with profile %s for a non-writable workspace", EnvDisableMode, policy.ProfilePi)
		}
		if len(p.Mode.ClientAllowedModes) == 0 {
			return fmt.Errorf("%s=false under profile %s requires a non-empty %s client-mode whitelist", EnvDisableMode, policy.ProfilePi, EnvAllowedModes)
		}
	}
	p.Mode.DisableClientMode = modeDisabled

	if len(p.AllowedHosts) == 0 {
		return fmt.Errorf("%s is required under profile %s: name the published endpoint and this instance's own listen address", EnvHTTPAllowedHosts, policy.ProfilePi)
	}
	// Agent selection is off by default under the profile: an agent name is a
	// host-side concept a caller cannot be trusted to pick, and the reserved
	// names agy accepts make a "none" sentinel ambiguous. Opening it is a
	// deliberate act that must name the whitelist at the same time, so an
	// explicit opt-out without a whitelist is refused rather than silently
	// exposing every host-configured agent name.
	agentOff, set, err := lookupBool(EnvDisableAgentSelection)
	if err != nil {
		return err
	}
	if !set {
		agentOff = true
	}
	p.DisableAgentSelection = agentOff
	if !agentOff && len(p.AllowedAgents) == 0 {
		return fmt.Errorf("%s is off under profile %s, so %s must name the agents a caller may select", EnvDisableAgentSelection, policy.ProfilePi, EnvAllowedAgents)
	}
	// The inline-wait ceiling is part of the client-timeout budget, so under the
	// profile it must be stated rather than defaulted: an omitted or typo'd value
	// would silently land on 90s, which can outlast the client's own per-call
	// timeout and lose the job_id the still-running result carries.
	if !c.SyncWaitCapSet {
		return fmt.Errorf("%s is required under profile %s: set the inline-wait ceiling explicitly (for example 50s) so the client-timeout budget is a stated number", EnvSyncWaitCap, policy.ProfilePi)
	}
	if len(p.AllowedRoots) == 0 {
		return fmt.Errorf("%s is required under profile %s: name the single project root", EnvAllowedRoots, policy.ProfilePi)
	}
	if len(p.AllowedRoots) != 1 {
		return fmt.Errorf("%s must name exactly one root under profile %s (one instance serves one project); got %d", EnvAllowedRoots, policy.ProfilePi, len(p.AllowedRoots))
	}
	if p.DefaultCwd == "" {
		return fmt.Errorf("%s is required under profile %s: set it to the project snapshot root", EnvDefaultCwd, policy.ProfilePi)
	}
	if p.SessionPolicy == policy.SessionPolicyAllow {
		return fmt.Errorf("%s=%s conflicts with profile %s, which never exposes host conversation caches; use disabled, or managed-only (with %s) for Phase 3 continuation handles", EnvSessionPolicy, policy.SessionPolicyAllow, policy.ProfilePi, EnvSessionTTL)
	}
	if p.SessionPolicy == "" {
		p.SessionPolicy = policy.SessionPolicyDisabled
	}
	if p.MaxTimeout == 0 {
		return fmt.Errorf("%s is required under profile %s: set the per-job timeout budget (for example 20m)", EnvMaxTimeout, policy.ProfilePi)
	}
	if _, set := os.LookupEnv(EnvStateDir); !set || os.Getenv(EnvStateDir) == "" {
		return fmt.Errorf("%s is required under profile %s: give this instance its own job-state directory, never the default or a shared one", EnvStateDir, policy.ProfilePi)
	}
	if err := applyStateDirPrivacy(c); err != nil {
		return err
	}
	if c.InstanceID == "" {
		return fmt.Errorf("%s is required under profile %s: the deployment launcher must assign the instance identity", EnvInstanceID, policy.ProfilePi)
	}
	if c.ProjectID == "" {
		return fmt.Errorf("%s is required under profile %s: the deployment launcher must assign the project identity", EnvProjectID, policy.ProfilePi)
	}
	return nil
}

// applyStateDirPrivacy enforces the pi profile's state-directory privacy:
// the directory is instance-private state (job ownership, session handles
// and captured output all live here), so a group- or world-bit would let
// another local account read or tamper with them. The launcher creates the
// directory 0700; refuse a wider one instead of serving from it, and create
// a missing one 0700 so the invariant holds before the first job.
// POSIX-only for the same reason as the manifest permission check
// (internal/policy): Windows derives the mode from the read-only bit alone,
// so the check cannot say anything meaningful there.
func applyStateDirPrivacy(c *Config) error {
	info, err := os.Stat(c.StateDir)
	if err == nil {
		if !info.IsDir() {
			return fmt.Errorf("%s %q is not a directory", EnvStateDir, c.StateDir)
		}
		if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
			return fmt.Errorf("%s %q is group- or world-accessible (%s); keep the instance state directory private (0700)", EnvStateDir, c.StateDir, info.Mode().Perm())
		}
		return nil
	}
	if !os.IsNotExist(err) {
		return fmt.Errorf("stat %s %q: %w", EnvStateDir, c.StateDir, err)
	}
	if err := os.MkdirAll(c.StateDir, 0o700); err != nil {
		return fmt.Errorf("create %s %q: %w", EnvStateDir, c.StateDir, err)
	}
	return nil
}

// finishPolicy applies the policy to the shared defaults: the concurrency
// override and the default-timeout downshift. It runs after the policy is
// validated and only in Resolve (the wait subcommands never admit jobs).
//
// The downshift is not optional: DefaultTimeout is what a request without a
// timeout resolves to, and MaxTimeout is checked after that resolution, so a
// MaxTimeout below the default 30m would refuse every run that omits timeout.
func finishPolicy(c *Config) error {
	if raw := os.Getenv(EnvMaxConcurrency); raw != "" {
		n, err := strconv.Atoi(strings.TrimSpace(raw))
		if err != nil || n < 1 {
			return fmt.Errorf("%s %q: want a positive integer", EnvMaxConcurrency, raw)
		}
		c.MaxConcurrency = n
	}
	// managed-only serializes every job through one session slot (the fixed
	// sessions-live/sessions-out pair is what makes injection and capture
	// safe), so a higher concurrency would either fail at slot switching or
	// silently serialize while promising parallelism. Refuse the combination
	// instead of delivering less than the configuration advertises.
	if c.Policy.SessionPolicy == policy.SessionPolicyManagedOnly && c.MaxConcurrency > 1 {
		return fmt.Errorf("%s=%d conflicts with %s=%s: managed-only runs every job through one session slot, so set %s=1",
			EnvMaxConcurrency, c.MaxConcurrency, EnvSessionPolicy, policy.SessionPolicyManagedOnly, EnvMaxConcurrency)
	}
	if c.Policy.MaxTimeout > 0 && c.Policy.MaxTimeout < c.DefaultTimeout {
		c.DefaultTimeout = c.Policy.MaxTimeout
	}
	return nil
}

// controlPlaneEnvPrefix marks the variables that carry control-plane state:
// how this server authenticates its callers and which deployment it serves.
// No child process (the run-job supervisor, agy, agy's tools, hooks or MCP
// plugins) has any use for them, and MEASURED workspace hooks (agy 1.5.17,
// Phase 0 T3) execute with the spawning process's environment, so a workspace
// hook would otherwise read the bearer token straight out of env.
const controlPlaneEnvPrefix = "AGY_MCP_"

// SanitizeEnv returns environ with the agy-mcp control-plane variables
// removed. It is applied to every process agy-mcp spawns (the supervisor, the
// agy worker, and every probe), unconditionally: the token authorizes callers
// to this server, not anything a child could do with it, so there is no
// configuration in which a child should hold it. Everything else in the
// environment is passed through untouched, because agy needs HOME, PATH, its
// own OAuth or ADC configuration, and the host proxy settings.
func SanitizeEnv(environ []string) []string {
	kept := make([]string, 0, len(environ))
	for _, kv := range environ {
		name, _, found := strings.Cut(kv, "=")
		if found && strings.HasPrefix(name, controlPlaneEnvPrefix) {
			continue
		}
		kept = append(kept, kv)
	}
	return kept
}

// protectedChildEnvAllowlist is the whole environment a protected deployment
// passes to any child process: what agy and its tools genuinely need to run
// (a home, a path, locale and TLS trust, and the proxy that carries their
// controlled egress), and nothing else. Unlike the prefix strip above, this is
// a positive allowlist: a variable the control plane happens to hold (another
// credential, an unrelated secret, an internal endpoint) cannot reach a child
// by riding on an unconsidered name.
var protectedChildEnvAllowlist = map[string]bool{
	"HOME": true, "PATH": true,
	"LANG": true, "LC_ALL": true, "TZ": true,
	"SSL_CERT_FILE": true, "SSL_CERT_DIR": true,
	"HTTP_PROXY": true, "HTTPS_PROXY": true, "NO_PROXY": true,
	"http_proxy": true, "https_proxy": true, "no_proxy": true,
}

// SanitizeEnvStrict returns environ reduced to the protected allowlist. It is
// applied to the worker environment of protected jobs (the supervisor decides
// from the job's ownership record) and to every probe a protected instance
// runs. Order is unstable like SanitizeEnv's, and os/exec does not care.
func SanitizeEnvStrict(environ []string) []string {
	kept := make([]string, 0, len(protectedChildEnvAllowlist))
	for _, kv := range environ {
		name, _, found := strings.Cut(kv, "=")
		if found && protectedChildEnvAllowlist[name] {
			kept = append(kept, kv)
		}
	}
	return kept
}

// verifyDeploymentRecord loads and checks the state directory's deployment
// record under a protected profile. It is the fail-closed tie between the
// server and its controlled launcher (deploy/launch-pi.sh): no record, a
// record from another contract, another identity, or one without a snapshot
// fingerprint refuses the start, so a bare start of the pi profile, two
// instances sharing one state directory, and a snapshot change reusing an old
// deployment's identity are all configuration errors, not degraded starts.
func verifyDeploymentRecord(c *Config) error {
	rec, err := jobstore.ReadInstanceRecord(c.StateDir)
	if err != nil {
		return fmt.Errorf("profile %s requires the deployment record %s in the state directory %s: %w; deploy the instance with its controlled launcher (deploy/launch-pi.sh), which writes the record before the server starts", policy.ProfilePi, jobstore.InstanceRecordFile, c.StateDir, err)
	}
	if rec.Contract != jobstore.InstanceContract && rec.Contract != jobstore.InstanceContractV2 {
		return fmt.Errorf("deployment record contract %d is not understood by this build (want %d or %d); redeploy the instance with its launcher", rec.Contract, jobstore.InstanceContract, jobstore.InstanceContractV2)
	}
	if rec.ProjectID != c.ProjectID || rec.InstanceID != c.InstanceID {
		return fmt.Errorf("deployment record names project %q instance %q; this server is configured for project %q instance %q: the state directory belongs to another deployment", rec.ProjectID, rec.InstanceID, c.ProjectID, c.InstanceID)
	}
	if rec.SnapshotFingerprint == "" {
		return fmt.Errorf("deployment record carries no snapshot fingerprint; redeploy the instance so ownership and replays bind to a snapshot version")
	}
	// A v1 record can only serve the snapshot kind: the v2 fields it lacks
	// mean the read-only ceiling, and a manifest claiming any higher ceiling
	// with a v1 record means the deployment is half-upgraded (a v2 manifest
	// with a v1-shaped record).
	higherThanReadOnly := c.Policy.AccessCeiling != "" && c.Policy.AccessCeiling != policy.AccessReadOnly
	if rec.Contract == jobstore.InstanceContract && higherThanReadOnly {
		return fmt.Errorf("deployment record contract %d carries no writable-instance fields but the manifest grants ceiling %q; redeploy the instance so the launcher writes a contract-%d record", rec.Contract, string(c.Policy.AccessCeiling), jobstore.InstanceContractV2)
	}
	// The v2 fields, when present, are the record's copy of the manifest's
	// contract; both were written by the same launcher run, so a mismatch
	// means a half-configured deployment (a stale record against a new
	// manifest, or the reverse) and picking either side would silently
	// rebind the writable generation.
	if rec.Contract == jobstore.InstanceContractV2 {
		if rec.WorkspaceKind == "" || rec.AccessCeiling == "" || rec.WorkspaceEpoch == "" {
			return fmt.Errorf("deployment record contract %d is missing writable-instance fields (workspace_kind, access_ceiling, workspace_epoch); redeploy the instance", rec.Contract)
		}
		if c.Policy.WorkspaceEpoch != "" {
			if rec.WorkspaceKind != string(c.Policy.WorkspaceKind) || rec.AccessCeiling != string(c.Policy.AccessCeiling) || rec.WorkspaceEpoch != c.Policy.WorkspaceEpoch {
				return fmt.Errorf("deployment record names workspace %s/%s/%s; the manifest names %s/%s/%s; redeploy the instance so both name the same writable generation", rec.WorkspaceKind, rec.AccessCeiling, rec.WorkspaceEpoch, string(c.Policy.WorkspaceKind), string(c.Policy.AccessCeiling), c.Policy.WorkspaceEpoch)
			}
		}
	}
	// The manifest and the deployment record are two records of the same
	// snapshot version, written by the same launcher run. When they disagree the
	// deployment is half-configured (a stale record, a manifest from another
	// snapshot), and picking one over the other would silently rebind ownership
	// and idempotent replay to a version this instance does not actually serve.
	if c.Policy.SnapshotFingerprint != "" && c.Policy.SnapshotFingerprint != rec.SnapshotFingerprint {
		return fmt.Errorf("deployment record snapshot fingerprint %s does not match the project manifest's %s; redeploy the instance so both name the same snapshot version", rec.SnapshotFingerprint, c.Policy.SnapshotFingerprint)
	}
	c.SnapshotFingerprint = rec.SnapshotFingerprint
	return nil
}
