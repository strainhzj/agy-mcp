// Package config resolves agy-mcp runtime configuration from environment and defaults.
package config

import (
	"errors"
	"fmt"
	"github.com/tphakala/agy-mcp/v2/internal/policy"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Environment variable names agy-mcp reads for its runtime configuration. They
// are exported so other packages (the doctor command, which names where each
// setting came from) reference the same identifier config resolves the setting
// from, rather than a second copy of the literal that could drift out of sync on
// a rename with no compile error.
const (
	EnvAgyPath      = "AGY_MCP_AGY_PATH"
	EnvDefaultModel = "AGY_MCP_DEFAULT_MODEL"
	EnvStateDir     = "AGY_MCP_STATE_DIR"
	EnvHTTPToken    = "AGY_MCP_HTTP_TOKEN"

	// EnvUsageInterval is how often the server refreshes its quota snapshot in
	// the background (a Go duration; 0 disables background probing).
	// EnvUsageLow and EnvUsageCritical are the remaining-quota percentages below
	// which a group reports the low and critical levels.
	EnvUsageInterval = "AGY_MCP_USAGE_INTERVAL"
	EnvUsageLow      = "AGY_MCP_USAGE_LOW"
	EnvUsageCritical = "AGY_MCP_USAGE_CRITICAL"
)

// Defaults for the quota settings.
const (
	DefaultUsageInterval        = 5 * time.Minute
	DefaultUsageLowPercent      = 25
	DefaultUsageCriticalPercent = 5

	// minUsageInterval is the shortest non-zero background probe interval. Each
	// probe spawns agy (about 1.6s of CPU, MEASURED against agy 1.2.16), so a
	// shorter period is refused rather than clamped.
	minUsageInterval = time.Minute
)

// Config holds resolved runtime settings.
type Config struct {
	AgyPath        string        // path to the agy binary
	SupervisorExe  string        // path to the agy-mcp binary used as the run-job supervisor
	StateDir       string        // root of the on-disk job store
	DefaultModel   string        // a model id (see list_models); empty means let agy use its configured default
	DefaultTimeout time.Duration // hard per-job timeout
	MaxConcurrency int           // global cap on concurrent jobs
	JobTTL         time.Duration // age after which finished jobs are GC'd
	HTTPToken      string        // optional bearer token for HTTP mode; empty = unauthenticated

	// ConversationIDWait bounds how long Manager.AwaitConversationID blocks waiting
	// for agy to name the conversation it created, so a fresh agy_run can report a
	// real conversation id instead of an empty one. It is a field rather than a
	// constant so that a test whose fake supervisor records no conversation id
	// does not pay the full budget on every agy_run. Zero disables the wait.
	ConversationIDWait time.Duration

	// ConversationCacheFile overrides where agy's conversation cache
	// (last_conversations.json) is read from. Empty means agy's default
	// location under the user's home. Primarily a test seam.
	ConversationCacheFile string

	// UsageInterval is the period of the background quota refresh; 0 disables
	// background probing, leaving only explicit agy_usage calls to probe.
	UsageInterval time.Duration
	// QuotaLow and QuotaCritical are fractions in [0, 1] of remaining quota below
	// which a group reports the low and critical levels (see manager.QuotaLevel).
	QuotaLow      float64
	QuotaCritical float64

	// HTTPGuard carries the HTTP transport limits (session idle timeout, session
	// count, in-flight requests, request rate). The zero value disables every
	// limit, which is upstream behavior; a protected profile applies its own
	// defaults. See policy.go in this package for the variables that feed it.
	HTTPGuard HTTPGuard

	// StateBudgetBytes bounds the job store's total size on disk. When the
	// store exceeds it, the GC pass evicts the oldest removable terminal jobs
	// until it fits. Zero disables the budget (upstream behavior); jobs a live
	// supervisor still owns are never evicted.
	StateBudgetBytes int64

	// SessionTTL is how long a managed-only session handle stays resolvable.
	// It is independent of JobTTL: a job dir may be collected long before the
	// handle it produced expires. Only meaningful with SessionPolicy managed-only,
	// where Resolve gives it the default when unset.
	SessionTTL time.Duration

	// Policy is the resolved deployment policy (see internal/policy and
	// policy.go in this package). The zero value keeps upstream behavior.
	Policy policy.Policy

	// Decision is the resolved model-decision routing configuration (see
	// policy.go in this package). The zero value keeps upstream behavior:
	// runs resolve to the caller's model or DefaultModel and never consult
	// the decision service.
	Decision DecisionConfig
	// ProjectID and InstanceID are deployment-assigned identities (AGY_MCP_PROJECT_ID,
	// AGY_MCP_INSTANCE_ID). They are empty unless a protected deployment set
	// them, and they never come from a tool call: a protected instance stamps
	// them into each job's ownership record and refuses jobs whose record does
	// not match.
	ProjectID  string
	InstanceID string
	// SnapshotFingerprint is the snapshot fingerprint from the deployment
	// record (see jobstore.InstanceRecord). It is set only under a protected
	// profile, and is stamped into every job's ownership record so ownership
	// and idempotent replay are bound to one snapshot version.
	SnapshotFingerprint string

	// SyncWaitCap is the resolved inline-wait ceiling for agy_run_sync and
	// agy_wait. SyncWaitCapSet records whether AGY_MCP_SYNC_WAIT_CAP was
	// explicitly set: the pi profile requires it, while an unset variable keeps
	// the upstream default. mcptools reads it through Manager.SyncWaitCap.
	SyncWaitCap    time.Duration
	SyncWaitCapSet bool
}

// baseConfig returns a Config carrying exactly the defaults shared by Resolve
// and ResolveWait (DefaultTimeout, MaxConcurrency, JobTTL). It is the single
// source of those defaults, so the two resolvers cannot drift apart.
func baseConfig() Config {
	return Config{
		DefaultTimeout:     30 * time.Minute,
		MaxConcurrency:     4,
		JobTTL:             24 * time.Hour,
		ConversationIDWait: DefaultConversationIDWait,
	}
}

// DefaultConversationIDWait is how long agy_run waits for agy's init event to name the
// conversation. agy emits it before any model work but after its own startup,
// which includes launching whatever MCP servers it is configured with, so the
// budget is generous relative to the roughly one second observed against a warm
// 1.1.8. Expiry is not a failure: agy_status reports the id once the event
// lands.
const DefaultConversationIDWait = 2 * time.Second

// Resolve builds a Config from environment variables and defaults.
func Resolve() (Config, error) {
	c := baseConfig()
	c.DefaultModel = os.Getenv(EnvDefaultModel)
	c.HTTPToken = os.Getenv(EnvHTTPToken)
	// The state root resolves BEFORE the policy: the protected profile's
	// manifest overlap check compares the manifest against this directory, so
	// it must already be resolved when that check runs. It used to resolve
	// after resolvePolicy, which left c.StateDir empty at the check, and
	// Abs("") is the process cwd, so under systemd (cwd /) every manifest
	// looked "inside the state directory /" and the instance refused to start
	// (MEASURED 2026-12-03 on the live deployment; the package tests missed it
	// because their cwd is the package directory, not /).
	stateRoot, err := resolveStateDir()
	if err != nil {
		return Config{}, err
	}
	c.StateDir = stateRoot

	// The deployment policy fails closed: an unusable root, an unknown profile
	// value, or a conflicting pi-profile setting refuses the start here, before
	// any job can run under a half-protected server. See policy.go in this
	// package for the variables and the profile requirements.
	if err := resolvePolicy(&c); err != nil {
		return Config{}, err
	}

	// Model-decision routing fails fast like the policy: an enabled decision
	// with a broken endpoint or task value would otherwise surface only on
	// the first job, and a disabled one must never carry a half-parsed
	// setting. See policy.go in this package.
	if err := resolveDecisionConfig(&c); err != nil {
		return Config{}, err
	}

	// The two lookup branches fail differently, on purpose.
	//
	// An explicit AGY_MCP_AGY_PATH is a claim about one specific binary, so a typo,
	// a non-executable file, or a bad PATH-relative name fails fast at startup
	// rather than surfacing on the first job.
	//
	// A bare PATH miss is not an error at all. initialize, tools/list, and
	// list_sessions never exec agy, so refusing to start would deny a client the
	// whole introspection surface over a binary it may not be about to use, and
	// would make the server unrunnable in a container that has no agy at all.
	// AgyPath is left empty and AgyBinary retries the lookup at exec time, where a
	// genuinely missing agy becomes a clear per-call error instead.
	if p := os.Getenv(EnvAgyPath); p != "" {
		resolved, err := lookupAgy(p)
		if err != nil {
			return Config{}, fmt.Errorf("%s %q: %w", EnvAgyPath, p, err)
		}
		c.AgyPath = resolved
	} else if resolved, err := lookupAgy("agy"); err == nil {
		c.AgyPath = resolved
	}

	self, err := resolveSupervisorExe()
	if err != nil {
		return Config{}, err
	}
	c.SupervisorExe = self

	// Quota settings fail fast like an explicit AGY_MCP_AGY_PATH: a typo here
	// would otherwise silently change which runs an optional priority refuses.
	// They are not in baseConfig, which holds only what ResolveWait shares; the
	// wait paths never read quota.
	if c.UsageInterval, err = parseUsageInterval(os.Getenv(EnvUsageInterval)); err != nil {
		return Config{}, fmt.Errorf("%s: %w", EnvUsageInterval, err)
	}
	if c.QuotaLow, err = parsePercent(EnvUsageLow, os.Getenv(EnvUsageLow), DefaultUsageLowPercent/100.0); err != nil {
		return Config{}, err
	}
	if c.QuotaCritical, err = parsePercent(EnvUsageCritical, os.Getenv(EnvUsageCritical), DefaultUsageCriticalPercent/100.0); err != nil {
		return Config{}, err
	}
	if c.QuotaCritical > c.QuotaLow {
		return Config{}, fmt.Errorf("%s (%v%%) must not exceed %s (%v%%)", EnvUsageCritical, c.QuotaCritical*100, EnvUsageLow, c.QuotaLow*100)
	}

	// The deployment record ties a protected instance to its controlled
	// launcher (deploy/launch-pi.sh): identity and the snapshot fingerprint
	// come from a record the launcher wrote into the state directory, never
	// from environment an operator can hand-fill for a bare start. Checked
	// before the concurrency override so the failure is the startup error,
	// not a later admission surprise.
	if c.Policy.Protected() {
		if err := verifyDeploymentRecord(&c); err != nil {
			return Config{}, err
		}
	}

	// The concurrency override and the default-timeout downshift run last: the
	// downshift needs the validated MaxTimeout, and both need the base defaults
	// already in place. See finishPolicy in policy.go.
	if err := finishPolicy(&c); err != nil {
		return Config{}, err
	}

	return c, nil
}

// parseUsageInterval parses AGY_MCP_USAGE_INTERVAL: empty is the default, 0
// disables background probing, and any other value must be a Go duration of at
// least one minute.
func parseUsageInterval(raw string) (time.Duration, error) {
	if raw == "" {
		return DefaultUsageInterval, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		// "0" parses as a duration, so only a malformed value reaches here.
		return 0, fmt.Errorf("parse %q: %w", raw, err)
	}
	if d == 0 {
		return 0, nil
	}
	if d < minUsageInterval {
		return 0, fmt.Errorf("%q is below the %s minimum (use 0 to disable background probing)", raw, minUsageInterval)
	}
	return d, nil
}

// parsePercent parses a percentage in 0..100 with an optional trailing % and
// returns it as a fraction; empty returns def. name prefixes the error.
func parsePercent(name, raw string, def float64) (float64, error) {
	if raw == "" {
		return def, nil
	}
	v, err := strconv.ParseFloat(strings.TrimSuffix(strings.TrimSpace(raw), "%"), 64)
	if err != nil || math.IsNaN(v) || v < 0 || v > 100 {
		return 0, fmt.Errorf("%s %q: want a percentage between 0 and 100", name, raw)
	}
	return v / 100, nil
}

// AgyBinary returns the absolute path to the agy binary. Every site that execs
// agy must go through it rather than reading AgyPath directly.
//
// AgyPath is empty when agy was not on PATH at startup, because Resolve defers
// that lookup instead of refusing to start (see Resolve). The lookup is retried
// here, at the moment agy is actually needed, so the error lands on the tool
// call that needs it. A side benefit: an agy installed after the server started
// is picked up without a restart.
//
// A path already resolved at startup is returned unchanged. Re-running LookPath
// per job would let a mid-session PATH change swap the binary under a running
// server, which is exactly the ambiguity the startup resolution removes.
func (c Config) AgyBinary() (string, error) {
	if c.AgyPath != "" {
		return c.AgyPath, nil
	}
	p, err := lookupAgy("agy")
	if err != nil {
		return "", pathLookupGuidance(err)
	}
	return p, nil
}

// lookupAgy resolves an agy name or path to an absolute executable path. It is
// shared by Resolve and AgyBinary so the two can never disagree about what
// counts as a usable binary. Absolutizing is not optional: agy runs under the
// supervisor with cmd.Dir set to the job's cwd, so a relative result (a relative
// override, or a relative PATH entry) would resolve against the wrong directory.
// Report the pre-Abs value on failure since Abs returns "" then.
//
// The LookPath error is returned unwrapped. Each caller knows what the name it
// passed meant and adds guidance to match: an explicit override that fails is a
// different problem from a bare PATH miss, and telling someone who just set
// AGY_MCP_AGY_PATH to set AGY_MCP_AGY_PATH points them away from the real fault.
func lookupAgy(name string) (string, error) {
	p, err := exec.LookPath(name)
	if err != nil {
		return "", err
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", fmt.Errorf("resolve agy path %q: %w", p, err)
	}
	return abs, nil
}

// pathLookupGuidance annotates a failed bare-name PATH lookup with the fix.
//
// exec.ErrDot is called out separately because it is not a missing binary at
// all: agy was found, through a relative PATH entry, and Go refuses to run it
// because the result would depend on the caller's working directory. That is
// precisely the situation a job hits, since each one runs with cmd.Dir set to
// its own cwd, so reporting it as "not found" would send the reader hunting for
// an installation that is already there.
func pathLookupGuidance(err error) error {
	if errors.Is(err, exec.ErrDot) {
		return fmt.Errorf("agy is on PATH only through a relative entry, which cannot be used because each job runs in its own working directory; set %s to an absolute path: %w", EnvAgyPath, err)
	}
	return fmt.Errorf("agy not found on PATH; set %s: %w", EnvAgyPath, err)
}

// resolveStateDir returns the job-state root: AGY_MCP_STATE_DIR (made absolute)
// or the XDG state-home fallback. Shared by Resolve and ResolveWait so the two
// cannot drift.
func resolveStateDir() (string, error) {
	stateRoot := os.Getenv(EnvStateDir)
	if stateRoot == "" {
		xdg := os.Getenv("XDG_STATE_HOME")
		if xdg == "" {
			home, err := os.UserHomeDir()
			if err != nil {
				return "", fmt.Errorf("resolve home: %w", err)
			}
			xdg = filepath.Join(home, ".local", "state")
		}
		stateRoot = filepath.Join(xdg, "agy-mcp")
	}
	// A relative override resolves against each process's own cwd; hook-wait runs
	// from the session cwd while the server does not, so the same relative value
	// would silently split the job store. Absolutize so every consumer agrees,
	// covering both the override and the XDG fallback.
	abs, err := filepath.Abs(stateRoot)
	if err != nil {
		return "", fmt.Errorf("resolve state dir %q: %w", stateRoot, err)
	}
	return abs, nil
}

// resolveSupervisorExe returns the path to the running agy-mcp binary, used as
// the run-job supervisor. Shared by Resolve and ResolveWait so the two cannot
// drift.
func resolveSupervisorExe() (string, error) {
	self, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("resolve own executable: %w", err)
	}
	return self, nil
}

// ResolveWait builds the minimal Config the wait-only subcommands (wait-job,
// hook-wait) need: the state dir, defaults, and its own executable path, with
// no agy binary lookup. Reading job status never execs agy, so requiring it on
// PATH would be an artificial failure for a pure observer. SupervisorExe is
// still resolved (unlike AgyPath): processAlive's fallback liveness check
// compares a job's recorded supervisor process name against
// m.cfg.SupervisorExe, and the wait subcommands run from the same agy-mcp
// binary that supervises jobs in the normal single-install case, so leaving
// it empty would make that fallback compare against filepath.Base(""), which
// can never match a real comm value and would misreport a live job as dead.
func ResolveWait() (Config, error) {
	stateDir, err := resolveStateDir()
	if err != nil {
		return Config{}, err
	}
	self, err := resolveSupervisorExe()
	if err != nil {
		return Config{}, err
	}
	c := baseConfig()
	c.StateDir = stateDir
	c.SupervisorExe = self
	// Cheap env reads carried for uniformity with Resolve; the wait paths do not
	// consume them today.
	c.DefaultModel = os.Getenv(EnvDefaultModel)
	c.HTTPToken = os.Getenv(EnvHTTPToken)
	// Some AGY_MCP_ variables are read nowhere in this package: AGY_MCP_WAIT_READY_FILE,
	// which the wait subcommands read in package main (see waitReadyFileEnv) at the
	// instant their signal handler is installed, and AGY_MCP_SYNC_WAIT_CAP, which
	// mcptools reads through Manager.SyncWaitCap (resolved in Resolve, so a protected
	// instance can refuse a missing or unparseable value instead of silently falling
	// back). Both are consumed past the point a resolved Config is threaded to, so routing
	// them through here would buy uniformity at the cost of carrying the values
	// through more signatures. Noted so an audit of the env surface from this file is
	// not misled. (AGY_MCP_AGY_PATH is also absent here, but for the reason this
	// function's own doc gives: the wait paths never exec agy.)
	return c, nil
}
