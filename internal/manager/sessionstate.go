// Path B session-state persistence: the T6-selected continuation mechanism
// (docs/pi-sandbox-hardening.md §3 T6, §4.7 Phase 3). A managed-only instance
// captures the whitelisted session-state subset a completed job leaves in the
// worker's ephemeral tmpfs, keeps it per handle under the control plane's
// state directory, and injects it into the fresh tmpfs of a continuation job.
// MEASURED against agy 1.5.17 (T6, 2026-12-04): continuation works only with
// that local subset present; a fresh seed with just the native conversation
// id silently forks a new session, so the capture-back channel and the
// returned-conversation consistency check below are load-bearing, not
// optimizations.
//
// The channels are two launcher-mounted directories under the state dir:
// sessions-live/current (control plane writes the handle's subset before a
// continuation spawns; the worker reads it read-only) and sessions-out/<job>
// (the worker writes its capture; the control plane validates and promotes).
// The worker never sees another handle's subset: only current/ exists at
// spawn time, and outboxes are keyed by job and emptied as they are
// processed. AGY_SESSION_IN/OUT carry the two paths to the generated wrapper.
package manager

import (
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/tphakala/agy-mcp/v2/internal/jobstore"
)

const (
	// sessionLiveDirName and sessionOutDirName are state-directory
	// subdirectories beside sessions/ (the handle index). The launcher binds
	// them into the worker namespace as /sesslive (read-only) and /sessout
	// (writable); the control plane reaches the same directories through its
	// own /state bind.
	sessionLiveDirName = "sessions-live"
	sessionOutDirName  = "sessions-out"

	// sessionLiveMount and sessionOutMount are the worker-namespace paths the
	// launcher binds the two channel directories at (launch-pi.sh). The
	// manager composes AGY_SESSION_IN/OUT from them.
	sessionLiveMount = "/sesslive"
	sessionOutMount  = "/sessout"

	// sessionOwnerFile records which job owns the two fixed current slots.
	// The next creation may switch them only after that job is terminal;
	// this prevents two creations that overlap before either worker starts
	// from changing the subset under the first worker.
	sessionOwnerFile = ".owner"

	// sessionEnvIn and sessionEnvOut carry the two channel paths to the
	// generated wrapper (agy-wrapped). They are wrapper-only consumers and
	// never reach agy itself; the supervisor appends them after the strict
	// environment allowlist exactly like AGY_WORKER_CWD.
	sessionEnvIn  = "AGY_SESSION_IN"
	sessionEnvOut = "AGY_SESSION_OUT"

	// sessionCurrentName is the fixed slot name in both channel directories.
	// Only these slots are bound into the worker, never their parents.
	sessionCurrentName = "current"

	// maxSessionStateBytes caps one handle's captured subset. The whitelist
	// already excludes credentials, settings, hooks and everything outside
	// the session-bearing paths; the cap bounds a single session's growth so
	// it cannot crowd the job store's budget. A capture over the cap is
	// dropped and the previous subset keeps serving (logged loudly): staying
	// one turn behind is recoverable, an unbounded write channel is not.
	maxSessionStateBytes = 64 << 20
)

// sessionStateWhitelist is the capture set relative to the worker's .gemini
// root, from the T6 first-turn diff (MEASURED against agy 1.5.17): the
// conversation-bearing files agy needs to resume. Trailing slashes name
// directory prefixes; the other entries are exact files. Everything else
// (credentials, settings, hooks, updater state, presence locks, cli logs) is
// never captured. The exact minimum within these prefixes is still open:
// presence locks and cli logs are probably inert, and tightening the set
// requires a fresh T6-style measurement (docs §3 T6, conclusion note).
var sessionStateWhitelist = []string{
	"antigravity-cli/brain/",
	"antigravity-cli/conversations/",
	"antigravity-cli/implicit/",
	"antigravity-cli/jetbox_summaries_proto.pb",
	"antigravity-cli/cache/last_conversations.json",
}

// sessionPathAllowed reports whether rel (slash-separated, relative to the
// worker's .gemini root) is inside the capture whitelist.
func sessionPathAllowed(rel string) bool {
	for _, w := range sessionStateWhitelist {
		if strings.HasSuffix(w, "/") {
			if strings.HasPrefix(rel, w) {
				return true
			}
		} else if rel == w {
			return true
		}
	}
	return false
}

func (m *Manager) sessionLiveDir() string { return filepath.Join(m.cfg.StateDir, sessionLiveDirName) }
func (m *Manager) sessionOutDir() string  { return filepath.Join(m.cfg.StateDir, sessionOutDirName) }

// sessionOutMarkerPath is the control-plane marker binding one job's outbox
// to the handle it continues. It is written at job creation and read at the
// output gate (presentConversationID) and during sync; a worker can never
// write it (it lives outside the /sessout mount the wrapper writes).
func sessionOutMarkerPath(stateDir, jobID string) string {
	return filepath.Join(stateDir, sessionOutDirName, jobID+".handle")
}

// copyWhitelistedTree copies src's whitelisted files under dst, returning the
// copied byte total. Non-whitelisted entries are skipped silently: the
// whitelist is the contract, and the worker side of the channel already
// pre-filters, so anything extra here is redundancy to ignore, not an alarm.
// A capture over maxSessionStateBytes fails the whole copy: the caller keeps
// the previous subset rather than storing a partial one.
func copyWhitelistedTree(srcRoot, dstRoot string) (int64, error) {
	var total int64
	err := filepath.WalkDir(srcRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(srcRoot, path)
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if !sessionPathAllowed(filepath.ToSlash(rel)) {
			return nil
		}
		if !d.Type().IsRegular() {
			// Never follow a worker-planted symlink or copy a device/FIFO:
			// the capture channel is writable by an untrusted worker, and
			// cp -a there could otherwise copy /seed credentials into the
			// control plane's session store.
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		total += info.Size()
		if total > maxSessionStateBytes {
			return fmt.Errorf("session subset exceeds %d bytes", int64(maxSessionStateBytes))
		}
		src, err := os.Open(path)
		if err != nil {
			return err
		}
		defer func() { _ = src.Close() }()
		dstPath := filepath.Join(dstRoot, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(dstPath), 0o700); err != nil {
			return err
		}
		dst, err := os.OpenFile(dstPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
		if err != nil {
			return err
		}
		if _, err := io.Copy(dst, src); err != nil {
			// The copy error is the one to report; closing a file that just
			// failed a write cannot produce a better one.
			_ = dst.Close()
			return err
		}
		return dst.Close()
	})
	return total, err
}

// bindJobToHandle writes the durable job-to-handle binding (the outbox
// marker): continuation jobs get it at creation (markContinuation), a minted
// first turn gets it here, so syncSessionState can route either job's
// capture to the same store.
func (m *Manager) bindJobToHandle(jobID, handle string) error {
	return m.markContinuation(jobID, handle)
}

// markContinuation records, durably and before the worker spawns, that jobID
// continues handle. The marker is what routes the job's capture back to the
// handle and what the output gate checks the returned conversation id
// against; without it a continuation job's capture would be indistinguishable
// from a first turn's.
func (m *Manager) markContinuation(jobID, handle string) error {
	if err := os.MkdirAll(m.sessionOutDir(), 0o700); err != nil {
		return err
	}
	return os.WriteFile(sessionOutMarkerPath(m.cfg.StateDir, jobID), []byte(handle), 0o600)
}

// removeContinuationState drops the marker and any outbox a failed job
// creation or spawn left behind. Called only from creation failure paths,
// where the worker either never ran or never captured.
func (m *Manager) removeContinuationState(jobID string) {
	_ = os.Remove(sessionOutMarkerPath(m.cfg.StateDir, jobID))
	_ = os.RemoveAll(filepath.Join(m.sessionOutDir(), jobID))
	// No worker was spawned for this job, so it is safe to release a slot
	// owner stamped by a staging/mark failure. Never clear another job's
	// ownership: that would let a new worker overwrite a live injection.
	ownerPath := filepath.Join(m.sessionLiveDir(), sessionOwnerFile)
	if b, err := os.ReadFile(ownerPath); err == nil && strings.TrimSpace(string(b)) == jobID {
		_ = os.Remove(ownerPath)
		_ = os.RemoveAll(filepath.Join(m.sessionLiveDir(), sessionCurrentName))
		_ = os.Remove(filepath.Join(m.sessionOutDir(), sessionCurrentName))
	}
}

// continuationHandleFor returns the handle jobID continues, if the job is a
// continuation (marker present and handle-shaped) and the record still
// resolves. An empty result means first turn, unknown job, or a handle that
// no longer resolves.
func (m *Manager) continuationHandleFor(jobID string) string {
	b, err := os.ReadFile(sessionOutMarkerPath(m.cfg.StateDir, jobID))
	if err != nil {
		return ""
	}
	handle := strings.TrimSpace(string(b))
	if !jobstore.ValidSessionHandle(handle) {
		return ""
	}
	return handle
}

// prepareSessionInjection stages handle's captured subset into the fixed
// sessions-live/current slot and resets the fixed sessions-out/current capture
// directory. The inner namespace binds only these two slots, never their
// parents. Switching archives the previous terminal job's capture before
// replacing current/, so no state is lost and no symlink is needed inside
// the worker namespace.
func (m *Manager) prepareSessionInjection(jobID, handle string) error {
	m.sessionsMu.Lock()
	defer m.sessionsMu.Unlock()
	if err := m.switchSessionSlotsLocked(jobID); err != nil {
		return err
	}
	if handle == "" {
		return nil // first turn: empty injection, capture only
	}
	m.syncSessionStateLocked(handle)
	stateDir, err := jobstore.SessionStateDir(m.cfg.StateDir, handle)
	if err != nil {
		return err
	}
	if _, err := os.Stat(stateDir); err != nil {
		// A resolved handle without its captured subset cannot continue:
		// injecting an empty subset is exactly the silent-fork shape T6
		// measured, so refuse the spawn instead of pretending it continued.
		return fmt.Errorf("session %s has no captured state: %w", handle, err)
	}
	live := filepath.Join(m.sessionLiveDir(), sessionCurrentName)
	if _, err := copyWhitelistedTree(stateDir, live); err != nil {
		return fmt.Errorf("stage session subset: %w", err)
	}
	return nil
}

// switchSessionSlotsLocked replaces the fixed slots for jobID. Callers hold
// sessionsMu. The owner check is what makes a shared slot safe: the previous
// job may still be running when a new creation reaches this point, and in
// that case changing current/ underneath it would corrupt its injection.
func (m *Manager) switchSessionSlotsLocked(jobID string) error {
	ownerPath := filepath.Join(m.sessionLiveDir(), sessionOwnerFile)
	if b, err := os.ReadFile(ownerPath); err == nil {
		prev := strings.TrimSpace(string(b))
		if prev != "" && prev != jobID {
			if prevMeta, loadErr := m.store.Load(prev); loadErr == nil {
				// The terminal sentinel is the normal release path; a live
				// owner without one still holds the slots. A dead owner
				// without one was interrupted (host reboot, service restart,
				// kill) and the recovery pass records that separately, so
				// reclaiming the slots here is safe and required: refusing
				// would lock every later job out of the session until JobTTL
				// reaped the dead job. The sentinel is checked first so the
				// normal path never pays for a liveness probe (or trips its
				// log line on every switch).
				if _, terminal := m.store.ExitCode(prev); !terminal {
					if m.processAlive(prevMeta) {
						return fmt.Errorf("session channels still owned by job %s without a terminal sentinel", prev)
					}
					log.Printf("session state: previous owner %s is gone without a sentinel; reclaiming the session slots", prev)
				}
			}
			if err := m.archiveCurrentLocked(prev); err != nil {
				return err
			}
		}
	}
	if err := os.MkdirAll(m.sessionLiveDir(), 0o700); err != nil {
		return err
	}
	if err := os.MkdirAll(m.sessionOutDir(), 0o700); err != nil {
		return err
	}
	live := filepath.Join(m.sessionLiveDir(), sessionCurrentName)
	if err := os.RemoveAll(live); err != nil {
		return err
	}
	if err := os.MkdirAll(live, 0o700); err != nil {
		return err
	}
	outCurrent := filepath.Join(m.sessionOutDir(), sessionCurrentName)
	if err := os.RemoveAll(outCurrent); err != nil {
		return err
	}
	if err := os.MkdirAll(outCurrent, 0o700); err != nil {
		return err
	}
	return os.WriteFile(ownerPath, []byte(jobID), 0o600)
}

// archiveCurrentLocked moves the fixed capture directory to its job-keyed
// archive. Callers hold sessionsMu and must have proved the job terminal.
func (m *Manager) archiveCurrentLocked(jobID string) error {
	current := filepath.Join(m.sessionOutDir(), sessionCurrentName)
	archived := filepath.Join(m.sessionOutDir(), jobID)
	if _, err := os.Lstat(current); os.IsNotExist(err) {
		return nil
	}
	if err := os.RemoveAll(archived); err != nil {
		return err
	}
	return os.Rename(current, archived)
}

// jobHasCapture reports whether jobID has a capture to promote, either in
// its archive or still in the fixed current slot under its ownership.
func (m *Manager) jobHasCapture(jobID string) bool {
	if info, err := os.Stat(filepath.Join(m.sessionOutDir(), jobID)); err == nil && info.IsDir() {
		return true
	}
	b, err := os.ReadFile(filepath.Join(m.sessionLiveDir(), sessionOwnerFile))
	if err != nil || strings.TrimSpace(string(b)) != jobID {
		return false
	}
	info, err := os.Stat(filepath.Join(m.sessionOutDir(), sessionCurrentName))
	return err == nil && info.IsDir()
}

// syncSessionState promotes every completed capture bound to handle and
// discards the rest. It is the public, locked entry point for the output
// gate and the injection path.
func (m *Manager) syncSessionState(handle string) {
	m.sessionsMu.Lock()
	defer m.sessionsMu.Unlock()
	m.syncSessionStateLocked(handle)
}

// syncSessionStateLocked is syncSessionState with sessionsMu held.
func (m *Manager) syncSessionStateLocked(handle string) {
	rec, err := jobstore.ReadSessionRecord(m.cfg.StateDir, handle)
	if err != nil {
		// The record is gone (expired, invalidated): its outboxes, if any,
		// are meaningless captures of a dead session. GC reaps them with the
		// orphan sweep below; nothing to promote.
		return
	}
	entries, err := os.ReadDir(m.sessionOutDir())
	if err != nil {
		if !os.IsNotExist(err) {
			log.Printf("session state: list outboxes: %v", err)
		}
		return
	}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".handle") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(m.sessionOutDir(), e.Name()))
		if err != nil || strings.TrimSpace(string(b)) != handle {
			continue
		}
		jobID := strings.TrimSuffix(e.Name(), ".handle")
		m.processOutbox(jobID, handle, rec)
	}
}

// observedConversationID reads the conversation id agy itself reported for
// the job, straight from the supervisor's progress and result files.
// Unlike Status.ConversationID it never falls back to the requested id: a
// continuation's meta.ConversationID names the conversation the caller asked
// to continue, and only agy's own report can reveal a silent fork (path B's
// consistency guard depends on the difference between the two).
func (m *Manager) observedConversationID(dir string) string {
	if prog, ok := jobstore.ReadProgressDir(dir); ok && prog.ConversationID != "" {
		return prog.ConversationID
	}
	if res, ok := readResultPayload(dir); ok {
		return res.ConversationID
	}
	return ""
}

// processOutbox promotes one job's capture into handle's store, or discards
// it. Promotion requires the job to have completed successfully and to still
// report the handle's own native conversation id: T6 measured that agy
// silently forks a new conversation when the injected subset cannot resolve
// the id, and a fork's capture describes a thread this handle never owned.
// A failed or interrupted run's capture is discarded too: the store then
// keeps serving the last good subset, one turn behind at worst, which the
// next turn's prompt can paper over. Every branch clears the outbox: a
// capture is consumed exactly once.
func (m *Manager) processOutbox(jobID, handle string, rec jobstore.SessionRecord) {
	// A capture may still be in the fixed slot when the final Status is the
	// first reader after completion. Archive it under its job id before the
	// next creation can switch the slot.
	if b, err := os.ReadFile(filepath.Join(m.sessionLiveDir(), sessionOwnerFile)); err == nil && strings.TrimSpace(string(b)) == jobID {
		if err := m.archiveCurrentLocked(jobID); err != nil {
			log.Printf("session state: archive current capture for %s: %v", jobID, err)
		}
	}
	outbox := filepath.Join(m.sessionOutDir(), jobID)
	st, err := m.status(jobID)
	switch {
	case err != nil:
		log.Printf("session state: job %s unreadable, dropping its capture: %v", jobID, err)
		m.clearOutbox(jobID)
		return
	case st.State != StateDone:
		log.Printf("session state: job %s ended %s, dropping its capture", jobID, st.State)
		m.clearOutbox(jobID)
		return
	}
	// Compare against the id agy itself reported, never the requested one:
	// for a continuation Status.ConversationID is seeded from meta, which is
	// the very id the handle maps to, so comparing it against the record
	// would make the fork guard always equal (and always pass).
	dir, dirErr := m.store.Dir(jobID)
	if dirErr != nil {
		log.Printf("session state: job %s unreadable, dropping its capture: %v", jobID, dirErr)
		m.clearOutbox(jobID)
		return
	}
	observed := m.observedConversationID(dir)
	if observed != rec.NativeID {
		log.Printf("session state: job %s continued handle %s but agy reported conversation %s (expected %s); the session forked silently, invalidating the handle and dropping the capture", jobID, handle, observed, rec.NativeID)
		m.clearOutbox(jobID)
		if err := jobstore.RemoveSessionRecord(m.cfg.StateDir, handle); err != nil {
			log.Printf("session state: remove forked handle record: %v", err)
		}
		if err := jobstore.RemoveSessionState(m.cfg.StateDir, handle); err != nil {
			log.Printf("session state: remove forked handle state: %v", err)
		}
		return
	}
	m.promoteSessionOutbox(handle, jobID, outbox)
	m.clearOutbox(jobID)
}

// promoteSessionOutbox replaces handle's stored subset with the validated
// contents of one job's outbox. The new subset is fully staged before the
// old one is replaced, so a failed copy keeps the previous subset intact
// (the session then continues one turn behind, logged loudly). Callers hold
// sessionsMu.
func (m *Manager) promoteSessionOutbox(handle, jobID, outbox string) {
	stateDir, err := jobstore.SessionStateDir(m.cfg.StateDir, handle)
	if err != nil {
		log.Printf("session state: %v", err)
		return
	}
	if err := os.MkdirAll(filepath.Dir(stateDir), 0o700); err != nil {
		log.Printf("session state: mkdir: %v", err)
		return
	}
	incoming := filepath.Join(filepath.Dir(stateDir), "state.incoming")
	_ = os.RemoveAll(incoming)
	total, err := copyWhitelistedTree(outbox, incoming)
	if err != nil {
		log.Printf("session state: job %s capture rejected (%v), keeping the previous subset", jobID, err)
		_ = os.RemoveAll(incoming)
		return
	}
	old := filepath.Join(filepath.Dir(stateDir), "state.previous")
	_ = os.RemoveAll(old)
	if err := os.Rename(stateDir, old); err != nil && !os.IsNotExist(err) {
		log.Printf("session state: swap old subset: %v", err)
		_ = os.RemoveAll(incoming)
		return
	}
	if err := os.Rename(incoming, stateDir); err != nil {
		log.Printf("session state: install new subset: %v", err)
		_ = os.RemoveAll(incoming)
		_ = os.Rename(old, stateDir)
		return
	}
	_ = os.RemoveAll(old)
	log.Printf("session state: handle %s subset updated from job %s (%d bytes)", handle, jobID, total)
}

// clearOutbox removes one job's outbox and marker. Best effort: a leftover
// is inert (the orphan sweep reaps it once its job is gone) and every
// failure here is already logged by the caller that mattered.
func (m *Manager) clearOutbox(jobID string) {
	_ = os.Remove(sessionOutMarkerPath(m.cfg.StateDir, jobID))
	_ = os.RemoveAll(filepath.Join(m.sessionOutDir(), jobID))
}

// sweepOrphanOutboxes removes outboxes and markers whose jobs no longer
// exist. Promotion consumes the ordinary outboxes; what survives here is
// debris from failed creations and dropped captures, and their jobs are gone
// by definition, so the debris can never be promoted again. Runs on the GC
// sweep, under sessionsMu.
func (m *Manager) sweepOrphanOutboxes() {
	m.sessionsMu.Lock()
	defer m.sessionsMu.Unlock()
	entries, err := os.ReadDir(m.sessionOutDir())
	if err != nil {
		if !os.IsNotExist(err) {
			log.Printf("session state: list outboxes: %v", err)
		}
		return
	}
	seen := map[string]bool{}
	for _, e := range entries {
		name := e.Name()
		if name == sessionCurrentName {
			continue // the fixed slot directory, never an orphan job
		}
		jobID := strings.TrimSuffix(name, ".handle")
		if seen[jobID] {
			continue
		}
		seen[jobID] = true
		if _, err := m.store.Load(jobID); err == nil {
			continue
		}
		m.clearOutbox(jobID)
	}
}

// concludeContinuation is the output gate for a finished continuation: the
// answer must report the handle's own native conversation id, or the session
// silently forked (T6 measured that agy does not error in that case) and the
// handle is invalidated instead of returned. On match the capture syncs into
// the store before the handle is handed back, so the next injection is
// current regardless of which caller reads first.
func (m *Manager) concludeContinuation(jobID, handle, nativeID string) string {
	rec, err := jobstore.ReadSessionRecord(m.cfg.StateDir, handle)
	if err != nil {
		log.Printf("session state: job %s's handle %s no longer resolves (%v); withholding the id", jobID, handle, err)
		m.clearOutbox(jobID)
		return ""
	}
	if nativeID != rec.NativeID {
		log.Printf("session state: job %s continued handle %s but agy reported conversation %s (expected %s); the session forked silently, invalidating the handle", jobID, handle, nativeID, rec.NativeID)
		m.clearOutbox(jobID)
		if err := jobstore.RemoveSessionRecord(m.cfg.StateDir, handle); err != nil {
			log.Printf("session state: remove forked handle record: %v", err)
		}
		if err := jobstore.RemoveSessionState(m.cfg.StateDir, handle); err != nil {
			log.Printf("session state: remove forked handle state: %v", err)
		}
		return ""
	}
	m.syncSessionState(handle)
	return handle
}
