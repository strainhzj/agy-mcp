// Package manager owns agy job lifecycle: spawning, status, cancel, and the
// model/session queries. It is transport-agnostic.
package manager

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/tphakala/agy-mcp/v2/internal/agyver"
	"github.com/tphakala/agy-mcp/v2/internal/config"
	"github.com/tphakala/agy-mcp/v2/internal/decision"
	"github.com/tphakala/agy-mcp/v2/internal/jobstore"
	"github.com/tphakala/agy-mcp/v2/internal/opsd"
	"github.com/tphakala/agy-mcp/v2/internal/policy"
	"github.com/tphakala/agy-mcp/v2/internal/proc"
)

// Manager coordinates jobs backed by an on-disk store.
type Manager struct {
	cfg       config.Config
	store     jobStore   // *jobstore.Store in production; an interface so tests can inject failures
	gate      *gate      // serializes conflicting jobs and caps total concurrency within this process
	xlock     *crossLock // serializes same-key jobs across sibling processes sharing the state dir
	cacheFile string     // agy conversation cache (last_conversations.json); injectable for tests
	idemMu    sync.Mutex
	idemKeys  map[string]bool // short-lived in-process idempotency claims; cross-process half lives in xlock

	// sessionsMu serializes the managed-only session index's lookup-or-mint
	// (two concurrent completions of the same conversation must observe one
	// handle). The records themselves live in the state dir; see
	// sessionhandles.go and jobstore/sessions.go.
	sessionsMu sync.Mutex

	// verifiedAgy is the agy path whose version has been checked and accepted in
	// this process; verifyMu guards it. Caching the path (rather than a bare
	// bool) means a configuration that resolves to a different binary is
	// re-checked instead of inheriting the previous verdict.
	verifyMu    sync.Mutex
	verifiedAgy string

	// readAgyVersion is an indirection over the free function of the same name so
	// a test can drive the version gate without a real agy on disk. Defaulted in
	// New; a field rather than a package var so tests stay isolated and parallel.
	readAgyVersion func(context.Context, string) (string, error)

	// Timing fields (not package globals) so tests stay isolated and can run in
	// parallel. conversationIDWait bounds AwaitConversationID's wait for agy's
	// init event; restoredPollInterval paces the liveness watcher for jobs whose
	// supervisor outlived a manager restart.
	conversationIDWait   time.Duration
	restoredPollInterval time.Duration

	// readStartTimeTicks is a per-instance indirection over the free function of
	// the same name (which has no fault-injection seam of its own), defaulted in
	// New, so a darwin-tagged test can force the startTimeMandatory fail-closed
	// spawn path in StartJob on its own *Manager without depending on an actual
	// sysctl read failure (not reliably reproducible for a real child process)
	// and without any risk of a package-level var leaking into another test.
	readStartTimeTicks func(int) (uint64, bool)

	// testHookMidRelease, when non-nil, is invoked by releaseKey between its two
	// unlock steps (the cross-process xlock.unlock and the in-process gate.release).
	// It exists only so a test can deterministically interpose a concurrent admit at
	// that intermediate point and pin the release-ordering invariant (issue #81);
	// production leaves it nil, so the check is a single never-taken branch.
	testHookMidRelease func()

	// quota is the in-memory quota snapshot (see quota.go). readUsage is the
	// probe and now the clock behind it, both indirections defaulted in New so a
	// test can drive the cache without a real agy or real time.
	quota     quotaCache
	readUsage func(context.Context) ([]byte, error)
	now       func() time.Time

	// probeGate bounds how many listing probes (list_models, list_agents,
	// agy_usage) a protected instance runs at once, so one caller cannot spend
	// unbounded concurrency on agy spawns through the cheap tools. Nil keeps
	// upstream behavior; set in New under a protected policy only.
	probeGate chan struct{}

	// decision is the model-selection routing state (see modeldecision.go):
	// the client exists only when AGY_MCP_MODEL_DECISION enables routing,
	// decisionCatalog caches the policy's inspect_policy answer that feeds
	// input building, and catalogInflight lets concurrent callers share one
	// fetch (the lock never spans the network). decisionMu guards the
	// catalog fields; now() provides the clock for their TTL and backoff so
	// tests stay deterministic.
	decisionClient       *decision.Client
	decisionMu           sync.Mutex
	decisionCatalog      *decision.PolicyCatalog
	decisionCatalogUntil time.Time
	catalogInflight      *decisionCatalogFlight
	catalogErr           error
	catalogErrAt         time.Time
}

// New constructs a Manager.
func New(c config.Config) *Manager {
	// Prefer an explicitly configured cache path; only fall back to the default
	// under HOME when none was given. Resolving the fallback here, rather than with
	// cmp.Or (which evaluates both args), keeps agyCachePath's home-dir lookup and
	// its failure log from running when an explicit ConversationCacheFile is set, so
	// that explicit path is never shadowed by a misleading "disabled" log.
	cacheFile := c.ConversationCacheFile
	if cacheFile == "" {
		cacheFile = agyCachePath()
	}
	m := &Manager{
		cfg:                  c,
		store:                jobstore.New(c.StateDir),
		gate:                 newGate(c.MaxConcurrency),
		xlock:                newCrossLock(c.StateDir),
		cacheFile:            cacheFile,
		idemKeys:             map[string]bool{},
		conversationIDWait:   c.ConversationIDWait,
		restoredPollInterval: 2 * time.Second,
		readStartTimeTicks:   readStartTimeTicks,
		now:                  time.Now,
	}
	// The version-probe indirection routes through probeEnv so the probe's
	// child environment follows the policy (strict under a protected profile).
	m.readAgyVersion = func(ctx context.Context, agy string) (string, error) {
		return readAgyVersion(ctx, agy, m.probeEnv())
	}
	// probeGate applies only to the listing probes (runJSONProbe); the
	// cold-start version gate inside agyBinaryChecked stays unbounded, since
	// every StartJob is already capped by the concurrency gate and the probe
	// itself is bounded by its own timeout.
	if c.Policy.Protected() {
		m.probeGate = make(chan struct{}, protectedProbeConcurrency)
	}
	m.readUsage = func(ctx context.Context) ([]byte, error) {
		return m.runJSONProbe(ctx, "/"+usageCommandName, usageProbeArgs(), "", true, usageProbeTimeout, usageProbeKillGrace)
	}
	// Model-decision routing: the client exists only when enabled, so an off
	// deployment never holds an endpoint URL or a token-file path (see
	// modeldecision.go).
	if c.Decision.Enabled() {
		m.decisionClient = decision.NewClient(c.Decision.Endpoint, c.Decision.TokenFile, c.Decision.Scenario, c.Decision.PolicyID, c.Decision.Timeout)
	}
	return m
}

// StartRequest describes a run to start.
type StartRequest struct {
	Prompt           string
	Model            string   // optional; falls back to cfg.DefaultModel, then reduced by modelID
	Effort           string   // optional; --effort <low|medium|high|xhigh>, reasoning effort for the session
	Mode             string   // optional; client-requested agy execution mode, validated by the resolved policy
	Agent            string   // optional; --agent <name>, selects a specific agy agent
	Sandbox          bool     // optional; --sandbox, runs agy with terminal restrictions
	Dirs             []string // repeated --add-dir
	SkipProjectRules bool     // optional; omits the implicit --add-dir <Cwd>, which loads the project's rule files on agy that needs it (MEASURED: agy 1.2.16 and 1.4.8 load them without it)
	ConversationID   string   // optional; --conversation <id>
	JSONSchema       string   // optional; --json-schema <inline schema or path>, constrains the final stream-json result
	IdempotencyKey   string   // optional; retry token used only by agy-mcp, never forwarded to agy
	Priority         string   // optional; "optional" lets StartJob refuse the run when the model's quota group is low (see checkPriority); never forwarded to agy and not part of the request key
	ContinueLatest   bool     // resolve cwd's latest conversation before the run
	Cwd              string   // optional; defaults to process cwd
	Timeout          time.Duration
	// Access is the raw access level a caller asked for (design section 3.2:
	// read-only/workspace-write/ops; empty resolves to read-only). It is
	// resolved against the manifest ceiling and the caller's ACL maximum in
	// normalize; only the resolved value reaches meta, ownership and the
	// request key. Unprotected deployments leave it empty.
	Access string
	// Caller is the caller identity the auth layer resolved from the bearer
	// token (design section 4.2-2: TokenInfo UserID). It is never derived
	// from a tool parameter, reaches meta and ownership, and is refused when
	// the ACL table does not know it. Unprotected deployments leave it
	// empty.
	Caller string

	// hooksSHA is the digest of the served tree's .agents/hooks.json at
	// admission (writable instances only); it travels to meta so the
	// supervisor's pre-release re-check compares against the vetted value.
	hooksSHA   string
	exportRoot string
	gitPath    string
	opsdSocket string

	// accessResolved is the access level normalize resolved for this request
	// (empty before normalize and on unprotected deployments, where the
	// concept does not exist). requestKey hashes it and meta/ownership carry
	// it: a retry whose resolved access differs is a different request.
	accessResolved string

	// sessionHandle is the resolved handle a continuation continues:
	// checkSessionPolicy records it when it swaps the caller's handle for the
	// native id, and the path-B injection channels use it to stage the
	// handle's session subset. It is control-plane routing state: it never
	// enters the args, the gate key or the persisted meta, which is why it
	// stays unexported.
	sessionHandle string

	// keyModel pins the caller-visible model (explicit value or the server
	// default, reduced by modelID) for requestKey, snapshotted by
	// normalizeRequest before model-decision routing can replace req.Model: a
	// decision that picks another model must not change the run's identity,
	// or an idempotency retry that re-decides under moved quota materials
	// would be refused as a different normalized request (see requestKey and
	// modelForKey). Like sessionHandle it is control-plane state: requestKey
	// reads it, the agy args never do. nil means a request built without
	// normalize (test literals), and requestKey falls back to Model there.
	keyModel *string

	// modelExplicit records whether the caller pinned a model. It reaches
	// applyModelDecision so enforce mode can turn the caller's pick into the
	// decision's first preference; suggest mode never sends one.
	modelExplicit bool

	// deferModelCheck marks that model-decision routing will pick the model
	// after the idempotency claim (StartJob runs decideAndCheck then): the
	// whitelist part of the run-options check is deferred to the resolved
	// model, while the agent and timeout constraints are enforced in
	// normalize as usual. false means req.Model is final and was fully
	// checked in normalize.
	deferModelCheck bool

	// decision records the model-selection outcome for meta.json and status
	// (nil when model-decision routing is off); see jobstore.DecisionRecord.
	decision *jobstore.DecisionRecord
}

// Job is the handle returned to callers.
type Job struct {
	ID string
	// ConversationID is the caller-visible conversation identifier, which the
	// session policy governs: managed-only carries the opaque handle (never
	// the native agy id; a continuation echoes the handle it sent, a fresh run
	// is empty until its first Status mints one), disabled is always empty,
	// and allow passes the native id through unchanged (upstream behavior).
	// Callers must not assume any policy's shape: report this field as-is and
	// use AwaitConversationID when a fresh run's handle is needed.
	ConversationID string
	State          string // "running"
}

// versionCheckTimeout bounds the `agy --version` probe so a wedged binary
// cannot park the tool call that triggered it.
const versionCheckTimeout = 10 * time.Second

// versionKillGrace is how long after the deadline kill the probe waits before
// abandoning its output pipes, so a descendant that inherited them cannot hold
// the probe open past its timeout.
const versionKillGrace = time.Second

// agyBinaryChecked resolves the agy binary and verifies it is new enough to
// drive, caching the verdict for the process.
//
// The check is deferred to first exec rather than done in config.Resolve for
// the same reason the PATH lookup is: initialize, tools/list and list_sessions
// never exec agy, so a server that refused to start without a suitable binary
// would deny a client the whole introspection surface over a binary it may not
// be about to use.
//
// Only success is cached. A missing or too-old agy re-checks on the next call,
// so installing or upgrading agy is picked up without restarting the server,
// which is the behaviour the deferred lookup already promises. The cost of that
// is one extra process spawn per call while agy is unusable, which is the error
// path.
func (m *Manager) agyBinaryChecked(ctx context.Context) (string, error) {
	agy, err := m.cfg.AgyBinary()
	if err != nil {
		return "", err
	}
	m.verifyMu.Lock()
	defer m.verifyMu.Unlock()
	if m.verifiedAgy == agy {
		return agy, nil
	}
	raw, err := m.readAgyVersion(ctx, agy)
	if err != nil {
		return "", fmt.Errorf("determine version of agy at %s: %w", agy, err)
	}
	v, perr := agyver.Parse(raw)
	if perr != nil {
		return "", fmt.Errorf("parse agy version from %s (%s): %w", versionOutputForMessage(raw), agy, perr)
	}
	if !v.AtLeast(agyver.Required) {
		return "", fmt.Errorf(
			"agy %s or newer is required (agy-mcp drives agy through --output-format stream-json); found %s at %s",
			agyver.Required, v, agy)
	}
	m.verifiedAgy = agy
	return agy, nil
}

// markAgyVerified records that the agy at path has already passed the version
// floor in this process, so the next agyBinaryChecked returns it without a fresh
// `agy --version` probe. Doctor uses it: checkAgyVersion runs the same
// read+parse+floor check agyBinaryChecked would, so priming the cache after it
// passes collapses the two probes one Doctor run would otherwise make into one.
// Priming a path that a later AgyBinary resolves differently is harmless:
// agyBinaryChecked re-probes on a cache miss.
func (m *Manager) markAgyVerified(agy string) {
	m.verifyMu.Lock()
	defer m.verifyMu.Unlock()
	m.verifiedAgy = agy
}

// probeCmd builds the command for one of the manager's short-lived agy probes.
// It exists so the console-window suppression both probes need is applied in one
// place a test can inspect, rather than being remembered separately at each site.
// env is the child environment the caller chose (see probeEnv); the probes exec
// agy directly, so they carry the same environment rule as every other spawn
// site, and under a protected policy that is the strict allowlist.
func probeCmd(ctx context.Context, agy string, env []string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, agy, args...)
	proc.ConfigureNoWindow(cmd)
	// Same environment rule as every other spawn: the control-plane variables
	// (the bearer token above all) never reach agy, including through the
	// probes, which run with the caller's cwd as their working directory on
	// the listing paths and would otherwise hand a workspace hook the token.
	cmd.Env = env
	return cmd
}

// protectedProbeConcurrency is how many listing probes a protected instance
// runs at once (see Manager.probeGate).
const protectedProbeConcurrency = 2

// probeSlot acquires one listing-probe slot when the instance bounds probe
// concurrency (a protected policy) and returns the release func. A nil gate
// keeps upstream behavior: no bound, no acquisition.
func (m *Manager) probeSlot() func() {
	if m.probeGate == nil {
		return func() {}
	}
	m.probeGate <- struct{}{}
	return func() { <-m.probeGate }
}

// probeEnv is the environment for one agy probe. Upstream strips the
// control-plane prefix; a protected instance reduces the environment to the
// strict child allowlist (config.SanitizeEnvStrict), because a probe's cwd can
// be caller-named and its child agy runs hooks and plugins that must not
// inherit anything else the control plane holds.
func (m *Manager) probeEnv() []string {
	if m.cfg.Policy.Protected() {
		return config.SanitizeEnvStrict(os.Environ())
	}
	return config.SanitizeEnv(os.Environ())
}

// readAgyVersion runs `agy --version` and returns its raw output.
//
// A non-zero exit is deliberately not treated as failure: --version is not
// listed in agy's --help, so its exit status is not a contract, and the output
// is what matters. Only a failure to execute at all (a missing or
// non-executable binary) is an error. stderr is folded in for the same reason,
// in case a future agy prints the version there. At most probeOutputLimit bytes
// of the merged output are kept, so a runaway agy cannot make the caller hold an
// unbounded buffer.
func readAgyVersion(ctx context.Context, agy string, env []string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, versionCheckTimeout)
	defer cancel()
	cmd := probeCmd(ctx, agy, env, "--version")
	// Without this, killing the process on deadline does not unblock the output
	// copy: the output copy reads through a pipe whose write end agy's descendants
	// inherit, so a grandchild that outlives the kill holds the read open and the
	// probe never returns. WaitDelay closes the pipes shortly after the kill.
	cmd.WaitDelay = versionKillGrace
	// One bounded writer for both streams, as CombinedOutput merges them, so a
	// broken or noisy agy cannot make the probe, and the reduction that follows,
	// hold an unbounded buffer.
	var out probeOutput
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	if err != nil {
		// Check the deadline BEFORE classifying the exec error. A ctx-killed
		// process surfaces as *exec.ExitError, which is indistinguishable from a
		// binary that merely exited non-zero, so swallowing it would let whatever
		// a wedged agy happened to print be parsed as its version and cached as
		// verified for the life of the process.
		if ctxErr := ctx.Err(); ctxErr != nil {
			if errors.Is(ctxErr, context.Canceled) {
				// The caller gave up. Say so, rather than blaming a binary that was
				// answering perfectly well.
				return "", fmt.Errorf("agy --version was cancelled: %w", ctxErr)
			}
			return "", fmt.Errorf("agy --version did not complete within %s: %w", versionCheckTimeout, ctxErr)
		}
		// WaitDelay fired while the deadline had NOT: agy answered and exited, but
		// a descendant kept the output pipe open, so exec abandoned the copy. The
		// version it printed is already buffered in out, and it is the whole point
		// of the probe. Refusing here would reject a working agy for the exact
		// reason WaitDelay was set in the first place. Fall through and let Parse
		// decide; if the output really was truncated, the parse failure says so.
		if !errors.Is(err, exec.ErrWaitDelay) {
			// A non-zero exit is not itself a failure: --version is not listed in
			// agy's --help, so its exit status is not a contract and the output is
			// what matters. Only a failure to execute at all is an error.
			if _, isExit := errors.AsType[*exec.ExitError](err); !isExit {
				return "", err
			}
		}
	}
	return out.String(), nil
}

// versionOutputForMessage returns the text a message quotes in place of the raw
// output of `agy --version`, for use after agyver.Parse has failed on it. Every
// message that quotes that output goes through here. readAgyVersion folds stderr
// into the output, so every stderr-echo path omits sign-in OAuth URL lines and
// reduces each AGY_ERROR line to its canonical status (runJSONProbe and
// versionOutputForMessage via redactStderrLines, and readStderrCopy via the
// same two stages directly so it can choose between signInURLWithheld and
// agyErrorWithheld; issues #205, #209, #211 and #228). Because stdout and stderr
// share one pipe, a stderr write can land after other bytes, where
// redactAgyErrorLines does not see it; cutSplicedAgyError
// first cuts such a segment at the marker. It also cuts a marker in another case
// or without the space after its colon, as a precaution: agy has not been seen to
// write either. MEASURED against agy 1.3.1 on 2026-10-07 (`agy --version` with
// stdout and stderr captured apart): stdout is "1.3.1", stderr is empty, the exit
// status is 0, and the same shape again against agy 1.4.6 (stdout "1.4.6"). That
// covers a normal run only; whether agy ever prints an
// AGY_ERROR line or sign-in prompt on --version, for example in a failure state,
// is NOT MEASURED.
// The reduction runs before the bound, so the cut never leaves a fragment of a
// line that was not reduced.
// Callers pass the unreduced output to agyver.Parse first, because the reduction
// can drop a version that shares a line with an AGY_ERROR segment it cannot
// decode. The result is a quoted string, or, when nothing is left of non-empty
// output, a plain phrase, so the message does not claim that agy printed nothing.
// Both AGY_ERROR steps key on the text AGY_ERROR, so a marker split by other
// bytes is not recognised.
func versionOutputForMessage(raw string) string {
	reduced := strings.TrimSpace(redactStderrLines(cutSplicedAgyError(raw)))
	if reduced == "" && strings.TrimSpace(raw) != "" {
		return "agy's output, which reduced to nothing once AGY_ERROR lines were left out of this message"
	}
	return strconv.Quote(keepTail(reduced, probeErrorLimit))
}

var (
	// textRunRE matches a run of characters between line and carriage-return
	// terminators, so a replacement over it never touches a terminator.
	textRunRE = regexp.MustCompile(`[^\r\n]+`)
	// agyErrorMarkerRE finds the AGY_ERROR marker in any case.
	agyErrorMarkerRE = regexp.MustCompile(`(?i)agy_error`)
)

// cutSplicedAgyError cuts every run of text at an AGY_ERROR marker, the text
// AGY_ERROR in any case, unless the run starts with the exact agyErrorPrefix, which
// redactAgyErrorLines reduces. What precedes the marker is kept; the rest of the
// run is dropped. Line and carriage-return terminators are kept, so a later run is
// never joined onto a cut one.
func cutSplicedAgyError(raw string) string {
	// The marker regexp has no literal prefix and is slow on large output, and
	// the usual output holds no marker at all.
	if !strings.Contains(strings.ToLower(raw), "agy_error") {
		return raw
	}
	return textRunRE.ReplaceAllStringFunc(raw, func(run string) string {
		if strings.HasPrefix(run, agyErrorPrefix) {
			return run
		}
		if loc := agyErrorMarkerRE.FindStringIndex(run); loc != nil {
			return run[:loc[0]]
		}
		return run
	})
}

// conversationIDPoll is how often the conversation-id wait re-reads the
// progress file. Its budget is config.ConversationIDWait.
const conversationIDPoll = 50 * time.Millisecond

// AwaitConversationID reports the conversation a run belongs to. It is the
// mandatory gate for a caller that wants to echo a conversation id back: it
// applies the session policy's caller-visible shape (the opaque handle under
// managed-only, the native id only under allow) where Job.ConversationID from
// StartJob already carries that policy-shaped value. A run that
// already names one (a continuation) returns it at once; a fresh one polls the
// job's progress file until the supervisor records the id agy reported, the job
// turns out to be over, the caller cancels ctx, or the budget expires. It returns
// "" when no id arrived, which is not an error: the id is still delivered by the
// next Status read.
//
// It is deliberately not part of StartJob. Only agy_run needs the id in its own
// response, because it returns before the run produces anything else; agy_run_sync
// takes it off the Status it already polls. While StartJob did the wait, agy_run_sync
// paid it before its own inline-wait deadline was set (run_sync.go computes that
// deadline from the time StartJob returns), so a call that outran the deadline overran
// its documented wait cap by roughly the budget. A call whose run ends inside the wait
// saw no saving at all, because the wait overlapped the run rather than preceding it.
//
// The budget is why agy_run is not return-immediately (the agy version gate is the
// other bounded wait, and only until it succeeds once), so it exits at
// the first opportunity rather than always sleeping it out. A terminal job is
// one such opportunity: the supervisor writes the progress file while decoding
// the stream and the exit-code sentinel only at the very end, so a visible
// sentinel with no recorded id means none is coming (the run died before agy's
// init event, or never started at all).
func (m *Manager) AwaitConversationID(ctx context.Context, job Job) string {
	// A session policy that forbids conversation identifiers also forbids
	// reporting one: the id would be a live agy session handle the caller
	// could hand straight back to conversation_id, which the policy refuses.
	// The job still runs; only the handle is withheld. Under managed-only the
	// withheld id reappears as the opaque continuation handle: a continuation
	// already has one (its first turn minted it), a fresh run gets nothing
	// here and its handle appears on the first completed Status read.
	switch {
	case m.cfg.Policy.SessionsAllowed():
		return m.awaitConversationID(ctx, job, func(id string) string { return id })
	case m.cfg.Policy.SessionPolicy == policy.SessionPolicyManagedOnly:
		// Lookup only, never mint: minting is a completion event (see
		// presentConversationID). A replay's Job.ConversationID may already be
		// the handle (findIdempotentJob reads it off Status), so an id in
		// handle shape passes through and a native id is looked up.
		return m.awaitConversationID(ctx, job, func(id string) string {
			if jobstore.ValidSessionHandle(id) {
				return id
			}
			return m.handleForNative(id, job.ID, false)
		})
	default:
		return ""
	}
}

// awaitConversationID is AwaitConversationID's poll loop; present is applied
// to every id the loop finds before it reaches the caller.
func (m *Manager) awaitConversationID(ctx context.Context, job Job, present func(string) string) string {
	if id := present(job.ConversationID); id != "" {
		return id
	}
	// A job id this manager did not issue has no conversation to wait for, which is
	// the same answer an expired budget gives.
	dir, err := m.store.Dir(job.ID)
	if err != nil {
		return ""
	}
	deadline := time.Now().Add(m.conversationIDWait)
	for {
		if p, ok := jobstore.ReadProgressDir(dir); ok && p.ConversationID != "" {
			return present(p.ConversationID)
		}
		if _, terminal := m.store.ExitCode(job.ID); terminal {
			// Re-read before giving up. The supervisor writes the progress file
			// before the sentinel, so a job that finished between the two reads
			// above has its id on disk even though the first read missed it;
			// returning "" here without looking again would discard it.
			if p, ok := jobstore.ReadProgressDir(dir); ok {
				return present(p.ConversationID)
			}
			return ""
		}
		if !time.Now().Before(deadline) {
			return ""
		}
		select {
		case <-ctx.Done():
			// The caller (the agy_run handler) has gone away, so stop polling rather
			// than parking it for the rest of the budget. The id is not lost: it stays
			// on disk in the progress file, so any later agy_status on this job returns
			// it once agy names the conversation, the same recovery an expired budget
			// relies on.
			return ""
		case <-time.After(conversationIDPoll):
		}
	}
}

// conversationLive reports whether some running job is already driving convID.
//
// The gate key alone cannot answer this. A fresh run keys on nothing (agy has
// not named its conversation yet at admission time), but the supervisor records
// that name in progress.json within about a second, and agy_run reports it to the
// caller. Without this scan a caller could take a still-running fresh run's id,
// pass it straight back as conversation_id, and be admitted under a conv key
// nobody holds, putting two agy sessions on one conversation: exactly the
// session-lock hang the gate exists to prevent.
//
// A scan is affordable here because it runs only on the continuation path, over
// jobs bounded by JobTTL. An unreadable job is skipped rather than treated as a
// match: refusing every continuation because one unrelated job dir is corrupt
// would be worse than the narrow race this closes.
func (m *Manager) conversationLive(convID string) (bool, error) {
	if convID == "" {
		// Every fresh job has an empty conversation id, so an empty query would
		// match all of them and refuse every run. Only the continuation path calls
		// this, but the guard belongs with the function rather than its caller.
		return false, nil
	}
	ids, err := m.store.List()
	if err != nil {
		// Fail closed, like admit and RestoreGate. Without a scan there is no way
		// to know whether the conversation is busy, and guessing "idle" admits the
		// second session this check exists to prevent. The message carries no id:
		// under managed-only the caller never gets to see native ids, and this
		// error can reach a refusal text verbatim.
		return false, fmt.Errorf("scan jobs to check whether the conversation is already running: %w", err)
	}
	for _, id := range ids {
		meta, err := m.store.Load(id)
		if err != nil {
			// One unreadable job dir must not refuse every continuation forever, so
			// this skips rather than failing closed; log it, because the skip is a
			// hole in the check and a silent one would be indistinguishable from a
			// conversation that really is idle.
			log.Printf("conversation check: skipping job %s with unreadable meta: %v", id, err)
			continue
		}
		if _, terminal := m.store.ExitCode(id); terminal {
			continue
		}
		if !m.processAlive(meta) {
			continue
		}
		if meta.ConversationID == convID {
			return true, nil
		}
		// A fresh run's id lives only in progress.json; meta never learns it.
		dir, err := m.store.Dir(id)
		if err != nil {
			log.Printf("conversation check: skipping job %s with unusable dir: %v", id, err)
			continue
		}
		if p, ok := jobstore.ReadProgressDir(dir); ok && p.ConversationID == convID {
			return true, nil
		}
	}
	return false, nil
}

// findIdempotentJob returns the existing job bound to req.IdempotencyKey. The
// key is an at-most-once creation token, not an agy argument: request identity is
// the normalized cwd plus the request itself (see sameRequest). Any
// unreadable job makes the lookup fail closed because it could be the binding
// this retry needs to find.
func (m *Manager) findIdempotentJob(req StartRequest, args []string, skipPermissions bool) (Job, bool, error) {
	if req.IdempotencyKey == "" {
		return Job{}, false, nil
	}
	ids, err := m.store.List()
	if err != nil {
		return Job{}, false, fmt.Errorf("scan jobs for idempotency_key %q: %w", req.IdempotencyKey, err)
	}
	for _, id := range ids {
		meta, err := m.store.Load(id)
		if err != nil {
			return Job{}, false, fmt.Errorf("read job %s while resolving idempotency_key %q: %w", id, req.IdempotencyKey, err)
		}
		if meta.IdempotencyKey != req.IdempotencyKey {
			continue
		}
		// Scope before comparison: a foreign or unattributed record is never
		// this instance's binding, so it is skipped rather than judged, and the
		// mismatch error below can only ever name this instance's own job id.
		// Naming a foreign id here would hand a caller an identifier from
		// another deployment purely by reusing its key; the state dir should
		// never hold a foreign record at all (RestoreAndCollect refuses it at
		// startup), so the skip is a defensive second line, and the retry
		// proceeds to create this instance's own binding for the key.
		if err := m.ownershipRefused(id); err != nil {
			continue
		}
		if meta.Cwd != req.Cwd || !sameRequest(meta, req, args, skipPermissions) {
			return Job{}, false, fmt.Errorf("idempotency_key %q is already bound to job %s with a different normalized request", req.IdempotencyKey, id)
		}
		// A persisted record that never recorded a supervisor PID is a
		// failed-creation remnant, not a job to replay. StartJob records PID>0 (via
		// UpdateMeta) before it returns and releases the claim, so any claim-free
		// record still at PID 0 is one whose creation failed and whose asynchronous
		// cleanup could not remove it (an ignored store.Remove error leaves it
		// behind). It represents a run that never started, and processAlive is false
		// for PID<=0 so Status would report it as interrupted; replaying it would
		// hand the caller a job that never ran. Skip it and let the caller start
		// fresh; a GarbageCollect pass reaps the orphan later.
		if meta.PID == 0 {
			continue
		}
		st, err := m.Status(id)
		if err != nil {
			return Job{}, false, fmt.Errorf("read job %s status for idempotency_key %q: %w", id, req.IdempotencyKey, err)
		}
		return Job{ID: id, ConversationID: st.ConversationID, State: st.State}, true, nil
	}
	return Job{}, false, nil
}

// normalizeRequest resolves every value that feeds the gate key, agy args,
// request key and persisted meta (cwd, model, timeout, and continue_latest) back
// into req, so all of them derive from one normalized request. The request key
// deliberately ignores the conversation continue_latest resolved (see
// requestKey). Keeping a resolved value in a
// separate local while req stays stale risks a later read of req.Model/req.Timeout
// silently bypassing the default fallback.
//
// The policy checks run inside this function on purpose: the resolved values
// are exactly what the policy must judge (the canonical cwd, the defaulted
// model and timeout), and the checks must gate the values before anything
// downstream (gate key, args, meta, the cache read for continue_latest) is
// derived from an input the policy was about to refuse. Under a restricted
// policy the canonical cwd and dirs come from the policy's own resolution, so
// meta.json, the request key and the --add-dir arguments all carry the same
// physical paths the check approved.
func (m *Manager) normalizeRequest(req StartRequest) (StartRequest, error) {
	p := m.cfg.Policy
	if err := m.checkSessionPolicy(&req); err != nil {
		return StartRequest{}, err
	}
	// The caller identity and the access level resolve before anything else
	// that could return job-affecting state: both reach meta, ownership and
	// the request key, and an unknown caller must fail the call outright
	// (design section 4.2-2). A deployment without an ACL leaves both empty
	// (upstream shape; read-only instances keep their single-token form).
	if p.Protected() && p.ClientACL != nil {
		if req.Caller == "" {
			return StartRequest{}, fmt.Errorf("no caller identity: the auth layer must resolve the bearer token to a caller row")
		}
		resolved, err := policy.CheckAccessLevel(req.Access, p.AccessCeiling, p.ACLCallerMax(req.Caller))
		if err != nil {
			return StartRequest{}, err
		}
		req.accessResolved = string(resolved)
	}
	if err := m.checkSchemaPolicy(&req); err != nil {
		return StartRequest{}, err
	}
	// The --mode flag is a server decision unless W1b explicitly opens a
	// protected writable instance's client-mode whitelist. The tool layer
	// handles raw-key presence; this is the manager-side backstop for direct
	// StartJob callers and validates every non-empty client value.
	if p.Protected() {
		if !p.WritableParametersAllowed() || p.Mode.DisableClientMode {
			if req.Mode != "" {
				return StartRequest{}, fmt.Errorf("mode is not accepted by this server; the server decides whether agy runs with a mode")
			}
		} else if err := p.Mode.CheckClientMode(req.Mode); err != nil {
			return StartRequest{}, err
		}
	} else if p.Mode.DisableClientMode && req.Mode != "" {
		return StartRequest{}, fmt.Errorf("mode is not accepted by this server; the server decides whether agy runs with a mode")
	}
	if p.Mode.FixedMode != "" {
		req.Mode = p.Mode.FixedMode
	}
	if p.ForceSandbox {
		req.Sandbox = true
	}
	if p.Restricted() {
		// The resolved access (not the ceiling) decides which W2 mounts this
		// request sees, so the access resolution above must already have run.
		resolvedAccess := p.AccessCeiling
		if req.accessResolved != "" {
			resolvedAccess = policy.AccessLevel(req.accessResolved)
		}
		cwd, err := p.CheckDirFor(req.Cwd, resolvedAccess)
		if err != nil {
			return StartRequest{}, err
		}
		req.Cwd = cwd
		dirs, err := p.CheckExtraDirsFor(req.Cwd, req.Dirs, resolvedAccess)
		if err != nil {
			return StartRequest{}, err
		}
		req.Dirs = dirs
	} else {
		cwd := req.Cwd
		if cwd == "" {
			wd, err := os.Getwd()
			if err != nil {
				// An empty cwd would run agy in whatever directory this process
				// inherited, and would be persisted as the job's cwd. Fail instead.
				// (The cwd itself has no bearing on serialization: conversation locking
				// uses only a resolved conversation id.)
				return StartRequest{}, fmt.Errorf("determine working directory: %w", err)
			}
			cwd = wd
		}
		// Canonicalize the cwd once so the gate key, cache lookups, cmd.Dir, and
		// persisted meta all share one spelling (see normalizeCwd). Report the
		// pre-normalization input on failure (normalizeCwd returns "" on error).
		normalized, err := normalizeCwd(cwd)
		if err != nil {
			return StartRequest{}, fmt.Errorf("normalize working directory %q: %w", cwd, err)
		}
		req.Cwd = normalized
	}
	explicitModel := req.Model != ""
	if req.Model == "" {
		req.Model = m.cfg.DefaultModel
	}
	// Reduce a whole `agy models` row to its id (see modelID). Applied after the
	// fallback above so it covers a configured AGY_MCP_DEFAULT_MODEL too, and
	// before anything below reads req.Model (the args, the request key, meta).
	req.Model = modelID(req.Model)
	// Snapshot the caller-visible model for requestKey before model-decision
	// routing below can replace req.Model (see StartRequest.keyModel).
	km := req.Model
	req.keyModel = &km
	req.modelExplicit = explicitModel
	// Model-decision routing (AGY_MCP_MODEL_DECISION). Nothing network-facing
	// happens here: the decide itself runs in StartJob after the idempotency
	// claim (see decideAndCheck), so a replay never pays a decision call and
	// a service outage in refuse mode never blocks the replay of an existing
	// job. What normalize does record is the one no-network outcome, suggest
	// with a caller-pinned model, and whether the model whitelist check is
	// deferred to the decided model.
	d := m.cfg.Decision
	switch {
	case !d.Enabled():
	case d.Mode == config.DecisionModeSuggest && explicitModel:
		req.decision = &jobstore.DecisionRecord{Mode: d.Mode, PolicyID: d.PolicyID, Degraded: decisionSkippedExplicit}
	default:
		req.deferModelCheck = true
	}
	if req.Timeout <= 0 {
		req.Timeout = m.cfg.DefaultTimeout
	}
	// The run options check is deliberately after the defaults resolution:
	// model here is what would actually run (the caller's value, or the server
	// default reduced by modelID), timeout is what would actually run, so an
	// omitted-but-defaulted timeout over the cap is refused here too. When
	// the decision will pick the model, the whitelist part is deferred to the
	// resolved model (decideAndCheck); the agent and timeout constraints are
	// still enforced here, so a locally invalid request never reaches the
	// decision service.
	if req.deferModelCheck {
		if err := p.CheckRunConstraints(req.Agent, req.Timeout); err != nil {
			return StartRequest{}, err
		}
	} else if err := p.CheckRunOptions(req.Model, req.Agent, req.Timeout); err != nil {
		return StartRequest{}, err
	}
	// Resolve continue_latest to a concrete conversation id before computing the
	// gate key and args, so serialization, the agy --conversation flag, and the
	// returned conversation id are all deterministic and consistent. Sessions
	// that would violate the policy never reach this read (checkSessionPolicy
	// refused them above).
	if req.ContinueLatest {
		if cid, ok := resolveLatest(m.cacheFile, req.Cwd); ok {
			req.ConversationID = cid
		}
	}
	return req, nil
}

// claimIdempotency runs the creation-claim prelude for a run that carries an
// idempotency key. It takes the short cross-process claim, then resolves any job
// already bound to the key. It returns:
//
//   - an empty key: no claim, found=false, and a no-op release.
//   - a key already bound to a matching job: that job with found=true and no held
//     claim (release already run); the caller replays it.
//   - a new key: found=false and a non-nil release that holds the claim. The
//     caller owns it and must run it once the job is durably created or its
//     failed-creation cleanup has completed.
//
// On any error the claim, if it was taken, is released before returning.
func (m *Manager) claimIdempotency(req StartRequest, args []string, skipPermissions bool) (existing Job, found bool, release func(), err error) {
	if req.IdempotencyKey == "" {
		return Job{}, false, func() {}, nil
	}
	locked, err := m.acquireIdempotency(req.IdempotencyKey)
	if err != nil {
		return Job{}, false, nil, fmt.Errorf("acquire idempotency_key %q: %w", req.IdempotencyKey, err)
	}
	if !locked {
		// The other creator may already have written meta.json but has not yet
		// finished the reliable-start sequence, or is still tearing a failed
		// creation down. Do not return that in-flight record; tell the caller to
		// retry the same key after the short claim clears.
		return Job{}, false, nil, fmt.Errorf("another agy job with idempotency_key %q is starting; retry with the same key", req.IdempotencyKey)
	}
	release = func() { m.releaseIdempotency(req.IdempotencyKey) }
	// Once the claim is ours, any matching meta belongs to a prior StartJob that
	// completed its creation path (or its failed-creation cleanup) and released the
	// claim, so its current status can be reported accurately, including terminal
	// replays.
	job, found, ferr := m.findIdempotentJob(req, args, skipPermissions)
	err = ferr
	if err != nil {
		release()
		return Job{}, false, nil, err
	}
	if found {
		release()
		return job, true, nil, nil
	}
	return Job{}, false, release, nil
}

// StartJob persists meta and spawns the detached supervisor.
func (m *Manager) StartJob(req StartRequest) (Job, error) {
	if err := m.CheckInterlock(); err != nil {
		return Job{}, err
	}
	// conversation_id and continue_latest are mutually exclusive: continue_latest
	// resolves to a conversation id that would otherwise silently overwrite the
	// explicit one, and the precedence even flips depending on whether the cache
	// resolves. Reject the combination outright (before any platform or filesystem
	// work) so the caller gets a deterministic error instead of a confusing winner.
	if req.ContinueLatest && req.ConversationID != "" {
		return Job{}, fmt.Errorf("conversation_id and continue_latest are mutually exclusive: pass one or the other")
	}
	// Job supervision is implemented on Linux (process groups, /proc) and Windows
	// (Job Objects, OpenProcess). On other platforms refuse before doing any work, so
	// the failure is a clear error rather than a half-spawned job. stdio/HTTP serve,
	// list_models, list_agents, list_sessions, and agy_usage still work everywhere.
	if !proc.Supported {
		return Job{}, proc.ErrUnsupported
	}
	req, err := m.normalizeRequest(req)
	if err != nil {
		return Job{}, err
	}

	// The workspace admission (design section 4.4-2): serialized by ws-adm,
	// sweep crash residue from the holder registry, then probe the workspace
	// lock. Contention refuses before any job exists (the lock's binding
	// acquisition happens in the supervisor, whose failure writes the
	// wslock_busy marker plus the ExitWsLockBusy sentinel onto the real job
	// dir). Only writable instances run the machinery: a read-only ceiling
	// (every v1 deployment) keeps upstream behavior untouched.
	if p := m.cfg.Policy; p.Protected() && p.AccessCeiling != "" && p.AccessCeiling != policy.AccessReadOnly {
		if err := m.admitWorkspace(req.accessResolved); err != nil {
			return Job{}, err
		}
		// The hooks identity is recorded at admission and re-checked by the
		// supervisor before the worker is released (design section 4.0-9).
		req.hooksSHA = policy.HooksDigest(p.SnapshotRoot)
		if req.accessResolved == string(policy.AccessWorkspaceWrite) || req.accessResolved == string(policy.AccessOps) {
			req.exportRoot = p.SnapshotRoot
			req.gitPath = p.TrustedGitPath
			if req.accessResolved == string(policy.AccessOps) {
				req.opsdSocket = p.OpsdSocket
			}
		}
	}

	// The skip-permissions decision is a policy property, so it rides through
	// the args builder explicitly and reaches sameRequest too: a keyless retry
	// of a pre-request-key job compares literal argv, and a flipped policy
	// would otherwise match a job built under the other setting.
	skipPermissions := !m.cfg.Policy.DisableSkipPermissions
	args := buildAgyArgsWithSkipPermissions(req, skipPermissions)

	// The idempotency claim is a short creation lock, independent of the
	// conversation gate below. Holding both dimensions separately is what makes
	// same-key/different-conversation and different-key/same-conversation races
	// safe at the same time. On the success path and the synchronous-cleanup
	// failure paths the claim is released when StartJob returns, and the persisted
	// meta becomes the durable retry record. An asynchronous-cleanup failure path
	// instead transfers releaseIdem to its cleanup goroutine (see the
	// releaseIdemOnReturn handoffs below) and releases the claim only after the
	// failed record is removed, so a retry that lands mid-cleanup is told to retry
	// ("is starting") rather than handed a job that is being torn down.
	existing, found, releaseIdem, err := m.claimIdempotency(req, args, skipPermissions)
	if err != nil {
		return Job{}, err
	}
	if found {
		return existing, nil
	}
	releaseIdemOnReturn := true
	defer func() {
		if releaseIdemOnReturn {
			releaseIdem()
		}
	}()

	// Model-decision routing runs only now, for a genuinely new job, after
	// the idempotency claim: a replay must not pay a decide call, and a
	// decision outage (refuse mode) must never block the replay of an
	// existing job. The model whitelist is enforced here on the final model
	// (deferred from normalize; see StartRequest.deferModelCheck).
	req, err = m.decideAndCheck(req)
	if err != nil {
		return Job{}, err
	}
	// The decided model changes the run's argv, so rebuild the args the job
	// will actually carry; the pre-decision args above served only the
	// idempotency comparison, whose key hashes the caller-visible model
	// (requestKey) and whose legacy branch must compare pre-decision argv.
	args = buildAgyArgsWithSkipPermissions(req, skipPermissions)

	// After the replay check on purpose: a retry of a job that already exists must
	// return it whatever its priority and the quota are now. A refusal creates
	// nothing, and the deferred release above frees the idempotency claim.
	if err := m.checkPriority(req); err != nil {
		return Job{}, err
	}

	// A retry that resolved to an existing job above needs no agy binary at all.
	// A genuinely new run does, and still checks the binary before reserving a
	// concurrency slot or creating a job directory.
	agy, err := m.agyBinaryChecked(context.Background())
	if err != nil {
		return Job{}, err
	}

	// Refuse a continuation of a conversation some running job already drives.
	// The gate covers two runs that both name the conversation up front; this
	// covers the case it cannot see, a still-running fresh run that agy has since
	// named. Checked before admission so a refusal burns no concurrency slot.
	if req.ConversationID != "" {
		live, err := m.conversationLive(req.ConversationID)
		if err != nil {
			return Job{}, err
		}
		if live {
			return Job{}, m.conversationBusyError(req)
		}
	}

	key := keyFor(req)
	outcome, err := m.admit(key)
	if err != nil {
		// The cross-process lock could not be established (e.g. the locks dir is
		// unwritable). Fail closed: starting without it could let a sibling process
		// run a conflicting same-conversation job.
		return Job{}, fmt.Errorf("acquire cross-process lock for this conversation: %w", err)
	}
	switch outcome {
	case acquireOK:
		// Slot and conversation lock reserved; proceed below.
	case acquireKeyBusy:
		return Job{}, m.conversationBusyError(req)
	case acquireAtCap:
		return Job{}, fmt.Errorf("agy-mcp is at its concurrency cap of %d running job(s); retry once one finishes", m.gate.cap())
	default:
		// Fail closed: a future acquireOutcome must never fall through and start a
		// job without a reserved slot or key.
		return Job{}, fmt.Errorf("internal admission error: unknown acquire outcome %d", outcome)
	}

	id, err := newID()
	if err != nil {
		m.releaseKey(key)
		return Job{}, fmt.Errorf("generate job id: %w", err)
	}
	meta := jobstore.Meta{
		ID:             id,
		AgyPath:        agy,
		Args:           args,
		Cwd:            req.Cwd,
		Model:          req.Model,
		ConversationID: req.ConversationID,
		IdempotencyKey: req.IdempotencyKey,
		Prompt:         req.Prompt,
		StartedAt:      time.Now().UTC(),
		BootID:         readBootID(),
		Timeout:        req.Timeout,
		Decision:       req.decision,
		Access:         req.accessResolved,
		Caller:         req.Caller,
		HooksSHA256:    req.hooksSHA,
		ExportRoot:     req.exportRoot,
		GitPath:        req.gitPath,
		OpsdSocket:     req.opsdSocket,
	}
	if req.IdempotencyKey != "" {
		meta.RequestKey = requestKey(req)
	}
	if meta.BootID == "" {
		// boot_id was unreadable, so this job's PID cannot be pinned to a boot. While
		// boot_id stays unreadable (e.g. a restricted container) liveness still works
		// via the PID and start-time checks; but if boot_id becomes readable later
		// (notably after a reboot) this job reads as not-alive, so it cannot be
		// restored across a manager restart and a recycled PID is never mistaken for
		// it. Surface the unreadable boot_id since it degrades cross-boot liveness.
		log.Printf("job %s: kernel boot id unreadable; cross-boot liveness degraded for this job", id)
	}
	dir, err := m.store.Create(meta)
	if err != nil {
		m.releaseKey(key)
		return Job{}, fmt.Errorf("create job store entry: %w", err)
	}
	// Stamp the ownership record before anything is spawned into the dir, so
	// every job a protected instance ever reads has one. On failure the dir is
	// removed: a protected instance never keeps a job it could not attribute.
	if err := m.writeOwnership(dir, req); err != nil {
		_ = m.store.Remove(id)
		m.releaseKey(key)
		return Job{}, fmt.Errorf("record job ownership: %w", err)
	}

	// Ops jobs are registered in the authoritative ledger before a supervisor
	// can start. A refused registration leaves no job directory behind.
	if req.opsdSocket != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		socket, ensureErr := opsd.NewClient(req.opsdSocket).EnsureJob(ctx, id)
		cancel()
		if ensureErr != nil {
			_ = m.store.Remove(id)
			m.releaseKey(key)
			return Job{}, fmt.Errorf("register ops job: %w", ensureErr)
		}
		if socket == "" {
			// The daemon opened the job but announced no gateway socket: the
			// worker's execution chain would be dead on arrival. Refuse the
			// job rather than admit one that cannot reach its gateway.
			_ = m.store.Remove(id)
			m.releaseKey(key)
			return Job{}, fmt.Errorf("register ops job: daemon returned no job socket")
		}
	}

	// Path B session channels (managed-only): every job gets a capture outbox,
	// and a continuation also gets its handle's stored subset staged into the
	// sessions-live channel before the worker spawns. Both stages fail the
	// creation (the dir is removed below the same way): a continuation that
	// silently lost its subset loses the thread (T6 measured agy's behavior),
	// and a first turn without a capture leaves its handle nothing to inject.
	sessionOut, sessionIn, err := m.openSessionChannels(id, req.sessionHandle)
	if err != nil {
		if req.opsdSocket != "" {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			_, _ = opsd.NewClient(req.opsdSocket).TerminalJob(ctx, id)
			cancel()
		}
		_ = m.store.Remove(id)
		m.removeContinuationState(id)
		m.releaseKey(key)
		return Job{}, err
	}

	cmd := exec.Command(m.cfg.SupervisorExe, "run-job", dir)
	// SanitizeEnv strips the control-plane variables (the bearer token and the
	// rest of this server's configuration namespace) from what the supervisor,
	// and through it agy and everything agy spawns, can see. Workspace hooks
	// run with this environment (MEASURED against agy 1.5.17), so the token
	// would otherwise be readable from a hook the job's cwd invited in.
	cmd.Env = config.SanitizeEnv(os.Environ())
	if sessionOut != "" {
		// Appended after the sanitizer on purpose: the session channels are
		// wrapper-only consumers (like AGY_WORKER_CWD below) - only the
		// generated agy-wrapped reads them.
		cmd.Env = append(cmd.Env, sessionEnvOut+"="+sessionOut)
		if sessionIn != "" {
			cmd.Env = append(cmd.Env, sessionEnvIn+"="+sessionIn)
		}
	}
	// Detach stdio: supervisor must not inherit the manager's stdout (the
	// JSON-RPC stream in stdio mode).
	cmd.Stdin = nil
	cmd.Stdout = nil
	cmd.Stderr = nil
	// StartDetached puts the supervisor in its own group/job and starts it detached
	// so it survives the manager's death (init adoption on Linux; a non-kill-on-close
	// Job Object on Windows).
	if err := proc.StartDetached(cmd); err != nil {
		// No supervisor was spawned, so the just-created job dir is a never-started
		// orphan; remove it now rather than leaving it for a later GarbageCollect.
		_ = m.store.Remove(id)
		m.removeContinuationState(id)
		m.releaseKey(key)
		return Job{}, fmt.Errorf("spawn supervisor: %w", err)
	}
	// Capture a handle to the supervisor's process tree so the record-pid failure
	// path below can terminate it (and any agy it already spawned) as a unit.
	// killOnClose=false: closing the handle on manager exit must NOT kill the tree,
	// so the detached supervisor still outlives the manager.
	grp, err := proc.Track(cmd, false)
	if err != nil {
		// Started but untrackable (Track only fails before Start, which succeeded).
		// Fail closed: kill the supervisor, then reap it and clean up in the
		// background, releasing the gate key only once it has fully exited. Releasing
		// after the supervisor is gone (rather than synchronously here) keeps a
		// conflicting same-key run from starting while the dying agy still holds its
		// session lock, matching abortSpawn's teardown contract. Track failed, so
		// there is no group handle to terminate; the direct process Kill is all that
		// is available.
		_ = cmd.Process.Kill()
		// The record is removed asynchronously (after cmd.Wait), so keep the
		// idempotency claim held until then: a retry that lands before the record is
		// gone must be told to retry, not handed this dying job.
		releaseIdemOnReturn = false
		go func() {
			_ = cmd.Wait()
			_ = m.store.Remove(id)
			m.releaseKey(key)
			releaseIdem()
		}()
		return Job{}, fmt.Errorf("track supervisor: %w", err)
	}
	// Record the supervisor PID (for liveness and cancel) and its start time (so a
	// later process that recycles the same PID within this boot is not mistaken for
	// the supervisor) with an atomic rewrite, so the just-spawned supervisor never
	// reads a half-written meta.json.
	meta.PID = cmd.Process.Pid
	if ticks, ok := m.readStartTimeTicks(cmd.Process.Pid); ok {
		meta.StartTimeTicks = ticks
	} else if startTimeMandatory {
		// darwin has no /proc/comm-style liveness fallback, so processAlive fails
		// closed without a recorded start time; a job must never persist a 0. The
		// read is a local lookup of a child we just forked, so a failure (after the
		// retries in readStartTimeTicks) means it almost certainly died instantly.
		// Tear it down and release the gate. abortSpawn removes the record and
		// releases the idempotency claim asynchronously, so hand it ownership.
		releaseIdemOnReturn = false
		m.abortSpawn(cmd, grp, id, key, releaseIdem)
		return Job{}, fmt.Errorf("record supervisor start time for pid %d", cmd.Process.Pid)
	}
	if err := m.store.UpdateMeta(meta); err != nil {
		// Without a persisted PID the supervisor would be untrackable
		// (uncancellable, and reported as not-alive). Fail closed: tear it down and
		// release the gate once it has fully exited (see abortSpawn).
		releaseIdemOnReturn = false
		m.abortSpawn(cmd, grp, id, key, releaseIdem)
		return Job{}, fmt.Errorf("record supervisor pid: %w", err)
	}
	// Wait for the supervisor in the background. cmd.Wait returns exactly when
	// the supervisor (and thus the job) exits, so this both reaps it (no zombie)
	// and releases the gate slot at the precise moment the job ends, with no
	// disk polling. The supervisor is detached and survives manager death; if
	// the manager dies first, init adopts and reaps it.
	go func() {
		_ = cmd.Wait()
		_ = grp.Close()
		m.releaseKey(key)
	}()

	// The conversation id is not resolved here. A continuation already carries it;
	// a fresh run is named by agy's init event a moment later, and waiting for that
	// is AwaitConversationID's job, paid only by the caller that reports the id in
	// its own response.
	// The caller-visible value follows the session policy: managed-only returns
	// the opaque handle the caller sent (req.ConversationID now holds the
	// native id, which must never reach a caller), the same shape as the
	// idempotent-replay path above and as Status; allow keeps upstream's
	// native passthrough byte-identical; disabled has nothing to return.
	// Returning the raw native id under managed-only would make StartJob
	// disagree with the replay path and re-open the F-09(2) leak on the first
	// caller that skips AwaitConversationID.
	return Job{ID: id, ConversationID: m.callerConversationID(req), State: StateRunning}, nil
}

// callerConversationID derives the value Job.ConversationID carries back to
// the caller, per the session policy: managed-only echoes the opaque handle
// (req.ConversationID holds the native id at this point, which must never
// reach a caller, and req.sessionHandle is the handle it sent); allow keeps
// upstream's native passthrough byte-identical; disabled has nothing to
// return. The idempotent-replay path and Status produce the same shape, so
// every StartJob caller sees one consistent contract.
func (m *Manager) callerConversationID(req StartRequest) string {
	if m.cfg.Policy.SessionPolicy == policy.SessionPolicyManagedOnly {
		return req.sessionHandle
	}
	return req.ConversationID
}

// openSessionChannels provisions the path B session mounts for a job (the
// caller removes the job dir and releases the gate key on the error it
// returns, the same teardown as every other creation failure). Every
// managed-only job gets a capture outbox, and a continuation also gets its
// handle's stored subset staged into the sessions-live channel before the
// worker spawns: a continuation that silently lost its subset loses the
// thread (T6 measured agy's behavior), and a first turn without a capture
// leaves its handle nothing to inject. The wrapper captures into the fixed
// current directory after agy exits; switchSessionSlotsLocked creates it
// before spawning. Every managed-only job owns the slots, including first
// turns (empty injection, capture only). Any other session policy returns
// empty channels and keeps the exact pre-path-B spawn shape.
func (m *Manager) openSessionChannels(id, sessionHandle string) (sessionOut, sessionIn string, err error) {
	if m.cfg.Policy.SessionPolicy != policy.SessionPolicyManagedOnly {
		return "", "", nil
	}
	sessionOut = sessionOutMount + "/" + sessionCurrentName
	if err := m.prepareSessionInjection(id, sessionHandle); err != nil {
		return "", "", fmt.Errorf("stage session subset: %w", err)
	}
	if sessionHandle != "" {
		if err := m.markContinuation(id, sessionHandle); err != nil {
			return "", "", fmt.Errorf("mark continuation: %w", err)
		}
		sessionIn = sessionLiveMount + "/" + sessionCurrentName
	}
	return sessionOut, sessionIn, nil
}

// abortSpawn tears down a supervisor that was started but cannot be recorded as
// a running job. It terminates the process group, then in the background reaps
// it and, only once it has fully exited (so nothing is still writing the job
// dir), removes the dir and releases the gate. Releasing only after the agy
// process group is gone keeps a conflicting same-key run from starting while the
// dying agy still holds its session lock. Both spawn-failure paths (start time
// unreadable on darwin, and UpdateMeta failure) share it so they cannot diverge.
//
// releaseIdem is the caller's idempotency-claim release (a no-op when the run
// carried no key). It runs only after the record is removed, so a retry that
// lands during cleanup is told to retry rather than handed this dying job.
func (m *Manager) abortSpawn(cmd *exec.Cmd, grp *proc.Group, id, key string, releaseIdem func()) {
	_ = grp.Terminate(syscall.SIGTERM)
	go func() {
		_ = cmd.Wait()
		_ = grp.Close()
		_ = m.store.Remove(id)
		m.releaseKey(key)
		releaseIdem()
	}()
}

// loadedJob is one job's meta from a single meta.json read, the shared input the
// GC and gate-restore decisions both need. Loading it once lets the fused startup
// pass (RestoreAndCollect) make both decisions without re-reading every job dir.
type loadedJob struct {
	id      string
	meta    jobstore.Meta
	metaErr error // non-nil if meta.json could not be loaded (missing, corrupt, or transient)
}

// loadJob reads one job's meta with a single store.Load.
func (m *Manager) loadJob(id string) loadedJob {
	meta, err := m.store.Load(id)
	return loadedJob{id: id, meta: meta, metaErr: err}
}

// RestoreAndCollect runs startup garbage collection and concurrency-gate
// restoration in a single job-store scan, halving the meta.json reads versus
// calling GarbageCollect and RestoreGate back to back (each previously loaded
// every job's meta). The single loadJob result is shared by both decisions; each
// still reads the exit_code sentinel itself, fresh, exactly as the two methods
// did standalone, so the sentinel's read count and freshness are unchanged. Each
// job's keep/remove and restore decisions are independent and mutually exclusive
// (GC only removes terminal or dead jobs; restore only re-occupies the gate for
// live ones), so one pass produces the same result as the two sequential scans it
// replaces.
//
// It fails closed like RestoreGate: if the jobs cannot be scanned the gate cannot
// be made safe, so it returns an error and startup should refuse rather than serve
// with an unrestored gate (a stricter contract than GarbageCollect alone, whose
// scan failure was previously only logged). The returned ids are the jobs GC
// removed (empty when JobTTL disables collection). Intended to run once at startup.
func (m *Manager) RestoreAndCollect() (removed []string, err error) {
	ids, err := m.store.List()
	if err != nil {
		return nil, fmt.Errorf("scan jobs for startup recovery: %w", err)
	}
	// Mirror GarbageCollect's JobTTL<=0 short-circuit: collection is disabled, but
	// the gate still must be restored, so the scan continues with GC skipped.
	gcEnabled := m.cfg.JobTTL > 0
	var cutoff time.Time
	if gcEnabled {
		cutoff = time.Now().Add(-m.cfg.JobTTL)
	}
	for _, id := range ids {
		l := m.loadJob(id)
		// A protected instance refuses to start over a store that holds jobs it
		// did not create: the state dir is instance-dedicated by contract, so a
		// foreign or unattributed record means the directory is shared or was
		// pointed at a reused one, and importing those jobs would hand this
		// instance's callers another instance's results (or let a replay bind
		// to them). Startup refuses and the operator points the instance at its
		// own dir; nothing is removed or adopted here.
		if m.cfg.Policy.Protected() {
			if err := m.ownershipRefused(l.id); err != nil {
				return nil, fmt.Errorf("startup recovery: state dir %s holds job %s without a matching ownership record for this instance: %w", m.cfg.StateDir, l.id, err)
			}
		}
		if gcEnabled && m.gcEvaluate(l, cutoff) {
			removed = append(removed, id)
			continue // removed; nothing to restore (a removed job was terminal or dead)
		}
		m.restoreEvaluate(l)
	}
	// Best-effort sweeps after the strict pass: dead session handles are
	// retired and the disk budget is enforced on startup too, so an oversized
	// store is bounded before the first job is admitted rather than waiting
	// for the first ticker tick.
	m.gcExpiredSessions()
	m.enforceStateBudget()
	return removed, nil
}

// GarbageCollect removes jobs older than the configured TTL. A job whose
// supervisor is still alive (including one that survived a manager restart) is
// never removed, even past the TTL, so a live job is never deleted out from
// under its supervisor. A non-positive TTL disables job collection. The same
// pass also retires expired managed-only session handles and enforces the
// state disk budget when configured, so one ticker drives all three sweeps.
func (m *Manager) GarbageCollect() ([]string, error) {
	removed, err := m.collectExpiredJobs()
	m.gcExpiredSessions()
	m.enforceStateBudget()
	return removed, err
}

// collectExpiredJobs is the TTL half of GarbageCollect, so the session and
// budget sweeps can share the same entry point without inheriting its
// JobTTL<=0 short-circuit.
func (m *Manager) collectExpiredJobs() ([]string, error) {
	if m.cfg.JobTTL <= 0 {
		return nil, nil
	}
	ids, err := m.store.List()
	if err != nil {
		return nil, err
	}
	cutoff := time.Now().Add(-m.cfg.JobTTL)
	var removed []string
	for _, id := range ids {
		if m.gcEvaluate(m.loadJob(id), cutoff) {
			removed = append(removed, id)
		}
	}
	return removed, nil
}

// gcEvaluate applies the keep-or-remove decision to one already-loaded job,
// removing its dir when collectable and reporting whether it did. cutoff is
// now-TTL. Callers must already have established JobTTL>0. It is the body of
// GarbageCollect's loop, factored out so the fused startup pass can reuse the one
// loadJob result without re-reading meta.json.
func (m *Manager) gcEvaluate(l loadedJob, cutoff time.Time) bool {
	// A protected instance never deletes a job it cannot attribute: the
	// ownership check is the same one Status applies, so a foreign, unowned
	// or other-snapshot record in the state dir is kept untouched and
	// reported to the operator, never reaped by a GC sweep that runs under a
	// shared or misdirected directory. Startup (RestoreAndCollect) already
	// refuses such a store; this keeps the background sweeps from becoming
	// the deletion path that bypasses that refusal.
	if err := m.ownershipRefused(l.id); err != nil {
		log.Printf("GC: keeping job %s without a matching ownership record for this instance", l.id)
		return false
	}
	if l.metaErr != nil {
		if errors.Is(l.metaErr, fs.ErrNotExist) {
			// meta.json is genuinely missing: an orphan from a crash between
			// Create's MkdirAll and its meta write, or a partial RemoveAll. It can
			// never be a live, attributable job (there is no PID or boot id to
			// check), so the old behavior of skipping it silently and forever let
			// orphans accumulate without bound. Reap it once it is older than the
			// TTL, judged by the dir mtime since there is no StartedAt; a fresh one
			// may be a job still mid-Create, so it is kept.
			if m.orphanExpired(l.id, cutoff) {
				if rerr := m.store.Remove(l.id); rerr != nil {
					log.Printf("GC: remove orphan job dir %s: %v", l.id, rerr)
					return false
				}
				return true
			}
			log.Printf("GC: orphan job dir %s (no meta.json) kept until older than the TTL", l.id)
			return false
		}
		// meta.json exists but could not be read or parsed: a transient error
		// (e.g. EMFILE/EIO) or a corrupt write. This is NOT an orphan and must not
		// be reaped by dir mtime: a valid long-running job's dir mtime is old
		// (writing to out/err does not bump the directory mtime), so reaping here
		// could delete a live job. Log and keep; a later sweep retries the Load.
		log.Printf("GC: job %s meta unreadable (not reaping, may be transient): %v", l.id, l.metaErr)
		return false
	}
	if !l.meta.StartedAt.Before(cutoff) {
		return false // too recent to collect (and so the exit_code sentinel is never read)
	}
	_, terminal := m.store.ExitCode(l.id)
	if !terminal {
		if m.processAlive(l.meta) {
			return false // still running; keep it
		}
		// Not alive and not terminal at the first read. The supervisor may have
		// written its sentinel and exited between the ExitCode and processAlive
		// checks above (the same race Status guards against); re-read once. If it
		// is now terminal the job just finished, so its result is freshly written
		// and unread; keep it this sweep and collect it on the next one (where the
		// first read sees the sentinel).
		//
		// A terminal job needs no equivalent guard. The supervisor writes
		// result.json before the exit-code sentinel, so once the sentinel exists
		// nothing is still writing the dir and it is safe to remove.
		if _, t := m.store.ExitCode(l.id); t {
			return false
		}
	}
	if err := m.store.Remove(l.id); err != nil {
		log.Printf("GC: remove expired job %s: %v", l.id, err)
		return false
	}
	return true
}

// orphanExpired reports whether the job dir for id, whose meta.json is missing,
// is older than the GC cutoff. It judges age by the directory's mtime because
// there is no StartedAt to read. A Dir or stat failure returns false, so a
// transient error never removes a dir that might still be in use.
func (m *Manager) orphanExpired(id string, cutoff time.Time) bool {
	dir, err := m.store.Dir(id)
	if err != nil {
		return false
	}
	info, err := os.Stat(dir)
	if err != nil {
		return false
	}
	return info.ModTime().Before(cutoff)
}

// gcInterval returns how often a long-lived server should sweep finished jobs:
// half the job TTL, so a finished job is collected within ~1.5x its TTL, floored
// at one minute so a tiny configured TTL cannot spin the ticker. A non-positive
// TTL returns 0, which disables periodic collection (matching GarbageCollect's
// own JobTTL<=0 short-circuit).
func gcInterval(ttl time.Duration) time.Duration {
	if ttl <= 0 {
		return 0
	}
	if d := ttl / 2; d > time.Minute {
		return d
	}
	return time.Minute
}

// RunPeriodicGCFromConfig runs periodic GC using the sweep interval derived from
// the configured JobTTL (see gcInterval). It blocks until ctx is cancelled, so
// callers run it in a goroutine; it is a no-op when JobTTL disables collection.
func (m *Manager) RunPeriodicGCFromConfig(ctx context.Context) {
	m.runPeriodicGC(ctx, gcInterval(m.cfg.JobTTL))
}

// runPeriodicGC sweeps finished jobs every interval until ctx is cancelled, so a
// long-running HTTP daemon does not accumulate finished job dirs between restarts.
// It reuses GarbageCollect, which never removes a still-alive job, so the ticker
// inherits that safety. It blocks; callers run it in a goroutine. A non-positive
// interval is a no-op.
func (m *Manager) runPeriodicGC(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		return
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if removed, err := m.GarbageCollect(); err != nil {
				log.Printf("periodic GC: %v", err)
			} else if len(removed) > 0 {
				log.Printf("periodic GC removed %d expired job(s)", len(removed))
			}
		}
	}
}

// conversationBusyError keeps the serialization refusal useful without
// leaking a native agy conversation id under managed-only. Upstream allow
// retains the id in the message; protected callers only ever know handles.
func (m *Manager) conversationBusyError(req StartRequest) error {
	if m.cfg.Policy.SessionPolicy == policy.SessionPolicyManagedOnly {
		return fmt.Errorf("another agy job is already running on this conversation; wait for it to finish or start a fresh run instead")
	}
	return fmt.Errorf("another agy job is already running on conversation %s; wait for it to finish or start a fresh run instead", req.ConversationID)
}

// reqFromMeta reconstructs the parts of a StartRequest that determine a job's
// gate key from its persisted meta. continue_latest is resolved into
// ConversationID at start time, so the conversation id alone reproduces the key
// the original run held.
//
// It used to re-normalize meta.Cwd as well, because the key was once derived
// from the directory and a legacy job's raw cwd would otherwise restore under a
// different key than a new same-directory run computed. Fresh runs stopped being
// keyed by directory when the conversation id started coming from agy's own
// stream, so keyFor reads nothing but ConversationID and the Abs plus
// EvalSymlinks (plus an os.Getwd for a relative cwd) ran once per job in the
// startup scan for a value nothing consumed.
func reqFromMeta(meta jobstore.Meta) StartRequest {
	return StartRequest{ConversationID: meta.ConversationID}
}

// RestoreGate re-acquires gate slots and keys for jobs whose detached supervisor
// survived a manager restart, so a new agy_run is serialized against them and the
// global cap accounts for them. Without this, a restored job is invisible to the
// gate and the cap could be bypassed, re-exposing the session-lock hang the gate
// prevents. The startup path uses RestoreAndCollect, which fuses this with
// GarbageCollect into one scan; this method remains for restore-only use and is
// exercised directly by tests.
//
// It fails closed: if the on-disk jobs cannot be scanned the gate cannot be made
// safe, so it returns an error and the caller should refuse to start rather than
// serve with an unrestored gate.
func (m *Manager) RestoreGate() error {
	ids, err := m.store.List()
	if err != nil {
		return fmt.Errorf("scan jobs to restore concurrency gate: %w", err)
	}
	for _, id := range ids {
		m.restoreEvaluate(m.loadJob(id))
	}
	return nil
}

// restoreEvaluate re-occupies the gate for one already-loaded job whose detached
// supervisor outlived a manager restart. It is the body of RestoreGate's loop,
// factored out so the fused startup pass can reuse the one loadJob result without
// re-reading meta.json. It reads the exit_code sentinel itself, fresh, so a job
// that finished since the meta was loaded is not restored into the gate.
func (m *Manager) restoreEvaluate(l loadedJob) {
	if l.metaErr != nil {
		// A job whose meta cannot be read cannot have its gate key recomputed or
		// its liveness checked, so its slot cannot be restored. Log it rather than
		// skipping silently: if such a job's supervisor is somehow still alive its
		// gate is not held, the one gap in this method's fail-closed contract.
		// GarbageCollect reaps the dir once it is older than the TTL.
		log.Printf("restore gate: skipping job %s with unreadable meta: %v", l.id, l.metaErr)
		return
	}
	if _, terminal := m.store.ExitCode(l.id); terminal {
		return // already finished; nothing to hold
	}
	if !m.processAlive(l.meta) {
		// An ops supervisor that died before terminal drain is reconciled by
		// ctl using the daemon's per-job cgroup checker. UNRESOLVED remains
		// explicit in the audit and the manager interlock.
		if l.meta.OpsdSocket != "" {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			drain, opsErr := opsd.NewClient(l.meta.OpsdSocket).TerminalJob(ctx, l.id)
			cancel()
			if opsErr != nil {
				log.Printf("restore ops job %s: terminal drain: %v", l.id, opsErr)
			} else if len(drain.Unresolved) != 0 {
				if dir, derr := m.store.Dir(l.id); derr == nil {
					_ = jobstore.WriteAuditIncompleteDir(dir)
				}
			}
		}
		// audit_missing 补写 (design section 4.4-5): a dead supervisor with no
		// completion sentinel and no audit trail died before closing its
		// audit - record the third audit state explicitly instead of leaving
		// a silent gap. Best effort: a failed write leaves the absence, which
		// the three-state rule reads the same way.
		if _, terminal := m.store.ExitCode(l.id); !terminal {
			if dir, derr := m.store.Dir(l.id); derr == nil {
				if _, aerr := os.Stat(jobstore.AuditPath(dir)); aerr != nil {
					_ = jobstore.WriteAuditMissingDir(dir)
				}
			}
		}
		return // supervisor gone; GarbageCollect will reap it
	}
	// forceAdmit counts the job and holds its key unconditionally: a restored job is
	// already running, so it must be tracked even past the cap (otherwise a new
	// same-key run could start once a slot frees and run concurrently with it, the
	// bypass this method prevents). It also best-effort re-takes the cross-process
	// lock so sibling processes are blocked again across the restart. A false return
	// means another restored job already holds this key, so it is already watched.
	key := keyFor(reqFromMeta(l.meta))
	if m.forceAdmit(key) {
		m.watchRestored(l.meta, key)
	}
}

// watchRestored releases a restored job's gate key once its detached supervisor
// exits. A restored job is not a child of this manager, so there is no cmd.Wait to
// release on; the watcher polls liveness instead. It only covers jobs that
// outlived a restart, so the polling cost is bounded.
func (m *Manager) watchRestored(meta jobstore.Meta, key string) {
	interval := m.restoredPollInterval
	dead := func() bool {
		if _, terminal := m.store.ExitCode(meta.ID); terminal {
			return true
		}
		return !m.processAlive(meta)
	}
	go func() {
		// Check once before waiting a full interval, so a supervisor that exits
		// right after startup does not hold its slot for a whole poll period.
		if !dead() {
			t := time.NewTicker(interval)
			defer t.Stop()
			for range t.C {
				if dead() {
					break
				}
			}
		}
		// The supervisor records the conversation id itself, so a restored job
		// needs nothing but its gate key released once the supervisor is gone.
		m.releaseKey(key)
	}()
}

// agy CLI flags, shared with tests so the flag strings cannot drift between
// the arg builder and its assertions.
const (
	dangerouslySkipPermissionsFlag = "--dangerously-skip-permissions"
	printTimeoutFlag               = "--print-timeout"
	modelFlag                      = "--model"
	effortFlag                     = "--effort"
	modeFlag                       = "--mode"
	agentFlag                      = "--agent"
	sandboxFlag                    = "--sandbox"
	addDirFlag                     = "--add-dir"
	conversationFlag               = "--conversation"
	jsonSchemaFlag                 = "--json-schema"
	promptFlag                     = "-p"
	outputFormatFlag               = "--output-format"
	disableSlashCommandsFlag       = "--disable-slash-commands"
	// streamJSONFormat is the only format agy-mcp drives. It is what makes the
	// conversation id observable mid-run (the init event carries it) and what
	// leaves an interrupted run with recoverable text; the single-object `json`
	// format emits nothing until the run completes, so neither would work.
	streamJSONFormat = "stream-json"
)

// workspaceDirs returns the directories passed to agy as --add-dir for req, in
// order: cwd first, then the caller's dirs. buildAgyArgs and the list_agents
// listing both derive their workspace set here, so the listing sees the same
// directories a run for the same cwd would (issue #203).
//
// cwd is made an agy workspace so the project's rule files (AGENTS.md and the
// like) load. MEASURED on agy 1.2.9: in print mode running inside a directory
// does not activate it as a workspace, so no rules load; --add-dir does, and
// from a subdirectory it still finds an AGENTS.md at the repo root. MEASURED
// on agy 1.2.16: cwd is a workspace without --add-dir (its AGENTS.md, also
// the repo root's from a subdirectory, and its .agents/hooks.json hooks load
// either way), so there the flag is redundant and the opt-out does not keep
// rules or hooks out; the same holds on agy 1.4.8. MEASURED on agy 1.4.8
// (issue #200): a directory passed only as --add-dir (cwd outside it) also
// loads its rules and runs its hooks; of the shapes measured, only a cwd
// outside the repository with no --add-dir for it kept them out. The flag
// stays because the floor is 1.1.15 and 1.2.9 needs it. Not added when a
// caller dir already names cwd.
func workspaceDirs(req StartRequest) []string {
	var dirs []string
	if !req.SkipProjectRules && req.Cwd != "" && !dirsInclude(req.Dirs, req.Cwd) {
		dirs = append(dirs, req.Cwd)
	}
	return append(dirs, req.Dirs...)
}

func buildAgyArgs(req StartRequest) []string {
	// The default stays skip-permissions-on: buildAgyArgs is the upstream
	// shape (tests, doctor and sameRequest's legacy branch rely on it), and
	// StartJob passes the policy-derived value explicitly.
	return buildAgyArgsWithSkipPermissions(req, true)
}

// buildAgyArgsWithSkipPermissions builds the agy argv, including
// --dangerously-skip-permissions only when skipPermissions is set. The flag
// stays first when present so the argv is byte-identical to what earlier
// releases built: sameRequest's keyless branch compares argv slices against
// persisted meta, so reordering the flags would refuse every keyless retry of
// an old job until GC reaps it.
func buildAgyArgsWithSkipPermissions(req StartRequest, skipPermissions bool) []string {
	var args []string
	if skipPermissions {
		args = append(args, dangerouslySkipPermissionsFlag)
	}
	args = append(args,
		printTimeoutFlag, req.Timeout.String(),
		outputFormatFlag, streamJSONFormat,
		// Keep caller prompts literal. Per agy's changelog, 1.1.9 added slash-command
		// and skill expansion to print mode together with --disable-slash-commands as
		// its opt-out, so without this a prompt whose leading token starts with "/"
		// (a path, a leading-slash sentence, or any caller text that happens to begin
		// with "/") is reinterpreted as a skill or command. The flag is functional in
		// headless -p, not merely accepted: the changelog introduces it as the opt-out
		// for that exact print-mode feature, unlike --effort which was accepted but a
		// no-op in -p until 1.1.10. Passing it on every run makes prompt semantics mean
		// what the caller wrote, independent of the installed agy version. Always
		// available because the agy floor (agyver.Required) is at or above the 1.1.9
		// that introduced the flag. It also disables --mode plan (MEASURED against agy
		// 1.1.15, 1.1.27, 1.4.6 and 1.4.8, issues #219 and #221), so plan is refused
		// at the tool boundary rather than this
		// flag being dropped for it; see the mode constants in internal/mcptools.
		disableSlashCommandsFlag,
	)
	if req.Model != "" {
		args = append(args, modelFlag, req.Model)
	}
	if req.Effort != "" {
		args = append(args, effortFlag, req.Effort)
	}
	if req.Mode != "" {
		args = append(args, modeFlag, req.Mode)
	}
	if req.Agent != "" {
		args = append(args, agentFlag, req.Agent)
	}
	if req.Sandbox {
		args = append(args, sandboxFlag)
	}
	for _, d := range workspaceDirs(req) {
		args = append(args, addDirFlag, d)
	}
	if req.ConversationID != "" {
		args = append(args, conversationFlag, req.ConversationID)
	}
	if req.JSONSchema != "" {
		args = append(args, jsonSchemaFlag, req.JSONSchema)
	}
	args = append(args, promptFlag, req.Prompt)
	return args
}

func newID() (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	// Time prefix keeps IDs roughly sortable.
	return fmt.Sprintf("%d-%s", time.Now().UnixNano(), hex.EncodeToString(b[:])), nil
}
