// Conversation continuation handles: the Phase 3 machinery a managed-only
// protected instance uses instead of native agy session ids. A handle is an
// opaque jobstore session record bound to this deployment's project, instance
// and snapshot fingerprint, issued only for a conversation a completed
// first-turn job of this instance produced, and resolved back to the native
// id only inside the manager, where it is handed to agy. A caller never sees
// a native id and can never admit one: resolution accepts only handles this
// instance wrote, and anything else reads as the same policy refusal.
//
// Upstream (SessionPolicy allow) none of this runs; disabled strips
// conversation ids entirely; managed-only is the middle path that keeps
// project-internal continuation without exposing host session state.
package manager

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/tphakala/agy-mcp/v2/internal/jobstore"
	"github.com/tphakala/agy-mcp/v2/internal/policy"
)

// sessionHandleEntropy is the random bytes behind one handle (32 hex chars).
const sessionHandleEntropy = 16

// resolveSessionHandle resolves one opaque handle to its native conversation
// id, refusing everything that is not exactly this deployment's own,
// unexpired record. Every refusal carries the same message: unknown,
// malformed, foreign and expired handles must be indistinguishable, or
// probing conversation_id values would reveal which ones this server holds.
func (m *Manager) resolveSessionHandle(raw string) (string, error) {
	policyErr := fmt.Errorf("conversation_id is not a valid session handle for this server (unknown, expired, or issued by another deployment or snapshot); start a fresh run and restate any needed context")
	if !jobstore.ValidSessionHandle(raw) {
		return "", policyErr
	}
	rec, err := jobstore.ReadSessionRecord(m.cfg.StateDir, raw)
	if err != nil {
		return "", policyErr
	}
	if rec.Contract != jobstore.SessionRecordContract ||
		rec.ProjectID != m.cfg.ProjectID ||
		rec.InstanceID != m.cfg.InstanceID ||
		rec.SnapshotFingerprint != m.cfg.SnapshotFingerprint {
		return "", policyErr
	}
	if m.now().After(rec.ExpiresAt) {
		return "", policyErr
	}
	return rec.NativeID, nil
}

// handleForNative returns the handle standing for nativeID, minting the
// record when allowMint is set and no record exists yet. It is the
// output-side counterpart of resolveSessionHandle: under managed-only, a
// completed first turn mints its handle here, and every later read of the
// same conversation returns the same handle.
//
// allowMint is true only where the manager knows the job is a DONE first
// turn (see presentConversationID); lookups (a running job, a continuation
// replay surfaced through AwaitConversationID) never mint, so a failed or
// still-running run can never produce a handle, and the record's provenance
// stays "a successful first turn of this instance".
//
// A write failure mints nothing and returns "": the caller then reports no
// conversation rather than one it cannot resolve later.
func (m *Manager) handleForNative(nativeID, jobID string, allowMint bool) string {
	if nativeID == "" || m.cfg.Policy.SessionPolicy != policy.SessionPolicyManagedOnly {
		return ""
	}
	m.sessionsMu.Lock()
	defer m.sessionsMu.Unlock()
	if h, ok := m.lookupSessionHandleLocked(nativeID); ok {
		return h
	}
	if !allowMint {
		return ""
	}
	handle, err := newSessionHandle()
	if err != nil {
		log.Printf("session handle: generate: %v", err)
		return ""
	}
	now := m.now()
	rec := jobstore.SessionRecord{
		Contract:            jobstore.SessionRecordContract,
		Handle:              handle,
		ProjectID:           m.cfg.ProjectID,
		InstanceID:          m.cfg.InstanceID,
		SnapshotFingerprint: m.cfg.SnapshotFingerprint,
		NativeID:            nativeID,
		FirstJobID:          jobID,
		CreatedAt:           now,
		ExpiresAt:           now.Add(m.cfg.SessionTTL),
	}
	if err := jobstore.WriteSessionRecord(m.cfg.StateDir, rec); err != nil {
		log.Printf("session handle: write: %v", err)
		return ""
	}
	return handle
}

// lookupSessionHandleLocked finds the unexpired, still-owned handle record
// for a native conversation id, if one exists. Callers hold sessionsMu. A
// record whose expiry passed is reported as absent (it no longer resolves)
// but is left on disk for the GC pass to reap.
func (m *Manager) lookupSessionHandleLocked(nativeID string) (string, bool) {
	handles, err := jobstore.ListSessionHandles(m.cfg.StateDir)
	if err != nil {
		log.Printf("session handle: list: %v", err)
		return "", false
	}
	for _, h := range handles {
		rec, err := jobstore.ReadSessionRecord(m.cfg.StateDir, h)
		if err != nil {
			continue
		}
		if rec.NativeID != nativeID ||
			rec.ProjectID != m.cfg.ProjectID ||
			rec.InstanceID != m.cfg.InstanceID ||
			rec.SnapshotFingerprint != m.cfg.SnapshotFingerprint ||
			m.now().After(rec.ExpiresAt) {
			continue
		}
		return rec.Handle, true
	}
	return "", false
}

// presentConversationID is the output-side gate every caller-facing
// conversation id passes through. allow keeps the native id (upstream);
// disabled strips it (no agy session identifier ever reaches a caller);
// managed-only maps it to the opaque handle, minting the record only when
// done is set, which is the manager's proof the first turn completed
// successfully (a failed or interrupted run leaves nothing to continue).
func (m *Manager) presentConversationID(jobID string, done bool, nativeID string, continuation bool) string {
	p := m.cfg.Policy
	switch {
	case p.SessionsAllowed():
		return nativeID
	case p.SessionPolicy == policy.SessionPolicyManagedOnly:
		if continuation {
			// A running continuation reports its handle from the marker
			// alone, before agy has named any conversation; only a done job
			// concludes against the observed id, and an empty observed id
			// stays withheld instead of masquerading as a fork. A
			// continuation never mints: the marker binds the job to the
			// handle it continues, and the output gate validates the id agy
			// reported against that handle before the handle is returned
			// (path B's consistency guard: T6 measured that agy silently
			// forks a new conversation instead of erroring when the
			// injected subset cannot resolve the id, so without this check
			// a contextless fork would masquerade as the session).
			if h := m.continuationHandleFor(jobID); h != "" {
				if !done {
					return h
				}
				if nativeID == "" {
					return ""
				}
				return m.concludeContinuation(jobID, h, nativeID)
			}
			// The marker is consumed (the gate already concluded this job)
			// or never existed for a job that claims a conversation: either
			// way a lookup is all a continuation may do. A matching record
			// is the session's own handle; a missing record is a rejected
			// fork or an expired session, and the id stays withheld.
			return m.handleForNative(nativeID, jobID, false)
		}
		if nativeID == "" {
			// A first turn without an observed conversation id has nothing to
			// mint from; the id (or its handle) arrives on a later Status
			// read once the stream names the conversation.
			return ""
		}
		h := m.handleForNative(nativeID, jobID, done)
		// A completed first turn's capture is its handle's initial subset:
		// bind the minting job to its new handle and sync, so the outbox is
		// promoted (and any earlier unread capture reaches the store) before
		// the handle is handed out, regardless of which caller reads first.
		if h != "" && done {
			// Bind when this job left a capture either already archived or
			// still in the fixed current slot. After promotion the capture is
			// consumed, so repeated Status reads do not recreate the marker.
			if m.jobHasCapture(jobID) {
				if err := m.bindJobToHandle(jobID, h); err != nil {
					log.Printf("session state: bind first turn %s to %s: %v", jobID, h, err)
				}
				m.syncSessionState(h)
			}
		}
		return h
	default:
		return ""
	}
}

// presentConversationIDReadOnly is presentConversationID without any of its
// writes: it never mints a handle, never concludes a continuation and never
// binds a job to one. SessionsAllowed keeps the native id; managed-only
// returns an already-minted handle when one exists and withholds the id
// otherwise, so a pure read cannot create session records and a conversation
// whose handle was never issued stays withheld exactly as an un-minted run
// would report it; a disabled gate strips it. It is the conversation spelling
// agy_lookup_by_key reports.
func (m *Manager) presentConversationIDReadOnly(nativeID string) string {
	p := m.cfg.Policy
	switch {
	case p.SessionsAllowed():
		return nativeID
	case p.SessionPolicy == policy.SessionPolicyManagedOnly:
		// jobID is used only by the mint path, which allowMint=false never
		// takes, so the empty id here never reaches a record.
		return m.handleForNative(nativeID, "", false)
	default:
		return ""
	}
}

// newSessionHandle returns a fresh handle string ("ah" plus 32 hex chars).
func newSessionHandle() (string, error) {
	b := make([]byte, sessionHandleEntropy)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "ah" + hex.EncodeToString(b), nil
}

// gcExpiredSessions removes session records whose expiry has passed. It runs
// on the same sweeps as job GC (and at startup), which is why a managed-only
// instance keeps JobTTL collection enabled: the ticker that reaps job dirs
// is the one that retires dead handles too. Records whose ownership no
// longer matches this deployment are kept, not reaped: they cannot resolve
// here, and deleting another deployment's state is not this sweep's call.
// An old snapshot's records are kept the same way: §5.E promises that a
// redeployed snapshot does not retroactively destroy the handles of the
// deployment it replaced (they just never resolve here).
func (m *Manager) gcExpiredSessions() {
	handles, err := jobstore.ListSessionHandles(m.cfg.StateDir)
	if err != nil {
		log.Printf("session GC: list: %v", err)
		return
	}
	now := m.now()
	for _, h := range handles {
		rec, err := jobstore.ReadSessionRecord(m.cfg.StateDir, h)
		if err != nil {
			continue
		}
		if rec.ProjectID != m.cfg.ProjectID || rec.InstanceID != m.cfg.InstanceID ||
			rec.SnapshotFingerprint != m.cfg.SnapshotFingerprint {
			// Foreign ownership or a superseded snapshot: kept, not reaped
			// (§5.E). They cannot resolve here, and this sweep is not the
			// place that decides what another deployment's state is worth.
			continue
		}
		if now.After(rec.ExpiresAt) {
			if err := jobstore.RemoveSessionRecord(m.cfg.StateDir, h); err != nil {
				log.Printf("session GC: remove %s: %v", h, err)
			}
			// The captured subset dies with the record: an expired handle's
			// state can never be injected again, and leaving it behind would
			// be unbounded disk under a rotating handle population.
			if err := jobstore.RemoveSessionState(m.cfg.StateDir, h); err != nil {
				log.Printf("session GC: remove %s state: %v", h, err)
			}
		}
	}
	m.sweepOrphanOutboxes()
}

// enforceStateBudget evicts the store's oldest removable terminal jobs until
// the job store sits below the eviction target. It is the disk half of the
// protected deployment's resource bounds: output caps bound one job, the
// budget bounds their sum. Jobs a live supervisor still owns, jobs that are
// not terminal, and jobs whose ownership does not match this instance are
// never evicted; when nothing removable fits the target the overrun is
// logged and left for the next sweep rather than deleting something live.
//
// The target is below the budget rather than at it, because the acceptance
// criterion (docs/pi-sandbox-hardening.md section 5.D) is that a sweep leaves
// the store under 90% of the budget. Evicting only until "just under the
// budget" would satisfy the letter of the bound while leaving a store one
// fresh job away from breaching it again, and a flood drill measuring the
// post-cleanup occupancy would fail. The margin is not wasted storage: it is
// the headroom that keeps the next job's output from immediately re-triggering
// an eviction.
//
// The size walk is one stat pass per job dir; it runs on GC sweeps only, not
// on any request path.
func (m *Manager) enforceStateBudget() {
	budget := m.cfg.StateBudgetBytes
	if budget <= 0 {
		return
	}
	ids, err := m.store.List()
	if err != nil {
		log.Printf("state budget: list jobs: %v", err)
		return
	}
	// Session records, captured subsets and the two channels are part of
	// the same bounded state root as jobs (path B is explicitly accounted
	// against AGY_MCP_STATE_BUDGET). Active handles are not evictable here;
	// their expiry GC is the reclamation path. Counting them ensures job
	// eviction makes room for session state instead of letting the two
	// halves each independently consume a full budget.
	total := dirSize(jobstore.SessionsDir(m.cfg.StateDir)) +
		dirSize(m.sessionLiveDir()) + dirSize(m.sessionOutDir())
	var removable []budgetCandidate
	for _, id := range ids {
		if m.ownershipRefused(id) != nil {
			continue // never reap what this instance cannot attribute
		}
		meta, err := m.store.Load(id)
		if err != nil {
			continue
		}
		_, terminal := m.store.ExitCode(id)
		if !terminal {
			if m.processAlive(meta) {
				// A running job is untouchable whatever its size.
				dir, derr := m.store.Dir(id)
				if derr == nil {
					total += dirSize(dir)
				}
			}
			// Dead but not yet terminal: the supervisor may be about to write
			// its sentinel; leave it to the TTL sweep as gcEvaluate does.
			continue
		}
		dir, derr := m.store.Dir(id)
		if derr != nil {
			continue
		}
		size := dirSize(dir)
		total += size
		at, atOK := m.store.CompletedAt(id)
		removable = append(removable, budgetCandidate{id: id, size: size, at: at, atOK: atOK, startedAt: meta.StartedAt})
	}
	target := stateBudgetEvictTarget(budget)
	if total <= target {
		return
	}
	// Oldest completion first; jobs with no computable completion time sort
	// last so an unknown age never wins the eviction race against a known one.
	sortCandidatesByAge(removable)
	over := total - target
	for _, c := range removable {
		if over <= 0 {
			break
		}
		if err := m.store.Remove(c.id); err != nil {
			log.Printf("state budget: remove %s: %v", c.id, err)
			continue
		}
		over -= c.size
		log.Printf("state budget: evicted job %s (%d bytes) to bring the store under the %d byte eviction target (%d byte budget)", c.id, c.size, target, budget)
	}
	if over > 0 {
		log.Printf("state budget: store is %d bytes over the eviction target with nothing removable; running jobs hold the rest", over)
	}
}

// stateBudgetEvictTargetPercent is the share of the budget a sweep aims to
// leave the store under. See enforceStateBudget for why this is below 100.
const stateBudgetEvictTargetPercent = 90

// stateBudgetEvictTarget returns the occupancy a sweep evicts toward: 90% of
// the budget, computed in integer arithmetic so the comparison is exact and
// does not drift with floating point.
func stateBudgetEvictTarget(budget int64) int64 {
	return budget * stateBudgetEvictTargetPercent / 100
}

// dirSize returns the total size of a directory tree's regular files. A walk
// error counts what was readable; the budget is a bound, not an audit.
func dirSize(dir string) int64 {
	var total int64
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	for _, e := range entries {
		if e.IsDir() {
			total += dirSize(filepath.Join(dir, e.Name()))
			continue
		}
		if info, err := e.Info(); err == nil {
			total += info.Size()
		}
	}
	return total
}

// budgetCandidate is one terminal job the state budget may evict: its id,
// its on-disk size, its completion time (known or not), and when it started.
type budgetCandidate struct {
	id        string
	size      int64
	at        time.Time
	atOK      bool
	startedAt time.Time
}

// sortCandidatesByAge orders eviction candidates oldest first: completion
// time when known, then start time, so two jobs whose sentinel files were
// written in the same instant still evict in launch order and an unknown age
// never wins the eviction race against a known one.
func sortCandidatesByAge(cs []budgetCandidate) {
	sort.Slice(cs, func(i, j int) bool {
		if cs[i].atOK != cs[j].atOK {
			return cs[i].atOK
		}
		if cs[i].atOK && !cs[i].at.Equal(cs[j].at) {
			return cs[i].at.Before(cs[j].at)
		}
		return cs[i].startedAt.Before(cs[j].startedAt)
	})
}
