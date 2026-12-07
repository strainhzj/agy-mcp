// Package opsd implements the minimal authoritative operations gateway ledger
// required by W1 (design section 4.7B): one fsynced WAL per instance, a
// shared serial boundary for every admission, per-job OPEN/CLOSING/TERMINAL
// protocol state, one-time HMAC tickets, explicit unresolved outcomes,
// evidence-only reconciliation, monotonic ops-issued state and permanent old
// instance retirement.
//
// W3 adds the systemd whitelist and script execution domain. This package
// deliberately does not execute host commands: a PREPARED action is a durable
// promise that the caller must either confirm, cancel, or leave UNRESOLVED.
package opsd

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	InstanceActive   = "active"
	InstanceRetiring = "retiring"
	InstanceRetired  = "retired"

	JobOpen     = "open"
	JobClosing  = "closing"
	JobTerminal = "terminal"

	ActionPrepared   = "prepared"
	ActionConfirmed  = "confirmed"
	ActionCancelled  = "cancelled"
	ActionUnresolved = "unresolved"
)

var (
	ErrClosed         = errors.New("operations gateway is closed")
	ErrBusy           = errors.New("operations gateway is busy")
	ErrDomainNotEmpty = errors.New("operations execution domain is not empty")
	ErrUnresolved     = errors.New("operations ledger has unresolved actions")
	ErrInvalidTicket  = errors.New("invalid operations ticket")
	ErrTicketConsumed = errors.New("operations ticket was already consumed")
	ErrActionPending  = errors.New("operations actions are still pending")
	ErrActionRejected = errors.New("operations action was rejected")
	ErrPersistence    = errors.New("operations ledger persistence failed")
)

// Record is one immutable WAL entry. Hash chains the canonical JSON of the
// record (with Hash empty) to PrevHash, so truncation, editing and reordering
// are detected on reopen.
type Record struct {
	Seq        uint64      `json:"seq"`
	PrevHash   string      `json:"prev_hash"`
	Hash       string      `json:"hash"`
	Kind       string      `json:"kind"`
	At         time.Time   `json:"at"`
	InstanceID string      `json:"instance_id"`
	JobID      string      `json:"job_id,omitempty"`
	ActionID   string      `json:"action_id,omitempty"`
	State      string      `json:"state,omitempty"`
	Evidence   string      `json:"evidence,omitempty"`
	Outcome    string      `json:"outcome,omitempty"`
	OpsIssued  bool        `json:"ops_issued,omitempty"`
	Drain      DrainResult `json:"drain,omitempty"`
}

// DrainResult distinguishes protocol completion from execution-domain
// confirmation. Unresolved actions prove the protocol ended, not that the
// domain stopped.
type DrainResult struct {
	Confirmed  int      `json:"confirmed"`
	Cancelled  int      `json:"cancelled"`
	Failed     int      `json:"failed,omitempty"`
	Skipped    int      `json:"skipped,omitempty"`
	Unresolved []string `json:"unresolved"`
}

type jobState struct {
	Protocol   string
	Actions    map[string]string
	ActionName map[string]string
	Outcomes   map[string]string
	Drain      DrainResult
}

// Ledger is the authoritative state machine. Every public transition takes
// the same mutex and appends/fsyncs before returning, so socket admissions and
// ctl reconciliation cannot interleave a check with its commit.
type Ledger struct {
	mu           sync.Mutex
	dir          string
	walPath      string
	instanceID   string
	secret       []byte
	file         *os.File
	records      []Record
	lastHash     string
	instance     string
	opsIssued    bool
	jobs         map[string]*jobState
	actions      map[string]string
	outcomes     map[string]string
	consumed     map[string]bool
	closed       bool
	poisoned     bool
	lockFile     *ledgerLock
	issuedMarker string
}

// OpenLedger opens or creates one instance ledger. A second writer is
// refused. Recovery turns every PREPARED action without a terminal record into
// UNRESOLVED; it never blindly replays host work.
func OpenLedger(dir, instanceID string, secret []byte) (*Ledger, error) {
	if instanceID == "" || !safeID(instanceID) {
		return nil, fmt.Errorf("invalid instance id")
	}
	if len(secret) < 32 {
		return nil, fmt.Errorf("operations secret must be at least 32 bytes")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	info, err := os.Stat(dir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("ledger directory must be private")
	}
	lock, err := lockLedger(dir)
	if err != nil {
		return nil, err
	}
	l := &Ledger{dir: dir, walPath: filepath.Join(dir, "ledger.jsonl"), instanceID: instanceID, secret: append([]byte(nil), secret...), instance: InstanceActive, jobs: map[string]*jobState{}, actions: map[string]string{}, outcomes: map[string]string{}, consumed: map[string]bool{}}
	if err := l.load(); err != nil {
		lock.Close()
		return nil, err
	}
	l.file, err = os.OpenFile(l.walPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		lock.Close()
		return nil, err
	}
	// Persist crash-derived unresolved outcomes before serving any request.
	var pending []string
	for id, state := range l.actions {
		if state == ActionPrepared {
			pending = append(pending, id)
		}
	}
	for _, id := range pending {
		jobID := ""
		for jid, job := range l.jobs {
			if _, ok := job.Actions[id]; ok {
				jobID = jid
				break
			}
		}
		if err := l.appendLocked("action_unresolved", jobID, id, ActionUnresolved, "recovered PREPARED action without a terminal record", DrainResult{}); err != nil {
			_ = l.file.Close()
			lock.Close()
			return nil, err
		}
	}
	l.lockFile = lock
	return l, nil
}

func (l *Ledger) load() error {
	f, err := os.Open(l.walPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 4096), 8<<20)
	var seq uint64
	prev := ""
	for scanner.Scan() {
		var r Record
		if err := json.Unmarshal(scanner.Bytes(), &r); err != nil {
			return fmt.Errorf("decode WAL: %w", err)
		}
		if r.Seq != seq+1 || r.PrevHash != prev || r.InstanceID != l.instanceID || r.Hash != recordHash(r) {
			return fmt.Errorf("WAL integrity failure at sequence %d", seq+1)
		}
		l.apply(&r)
		seq, prev = r.Seq, r.Hash
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	l.lastHash = prev
	return nil
}

func (l *Ledger) apply(r *Record) {
	l.records = append(l.records, *r)
	switch r.Kind {
	case "job_open":
		l.ensureJobLocked(r.JobID)
	case "job_closing":
		l.ensureJobLocked(r.JobID).Protocol = JobClosing
	case "job_terminal":
		j := l.ensureJobLocked(r.JobID)
		j.Protocol, j.Drain = JobTerminal, r.Drain
	case "action_prepared":
		l.ensureJobLocked(r.JobID)
		l.jobs[r.JobID].Actions[r.ActionID] = ActionPrepared
		l.jobs[r.JobID].ActionName[r.ActionID] = r.Evidence
		l.jobs[r.JobID].Outcomes[r.ActionID] = ""
		l.actions[r.ActionID] = ActionPrepared
		l.outcomes[r.ActionID] = ""
	case "action_confirmed", "action_cancelled", "action_unresolved", "action_reconciled", "action_rejected":
		l.actions[r.ActionID] = r.State
		l.outcomes[r.ActionID] = r.Outcome
		for _, j := range l.jobs {
			if _, ok := j.Actions[r.ActionID]; ok {
				j.Actions[r.ActionID] = r.State
				j.Outcomes[r.ActionID] = r.Outcome
			}
		}
	case "ticket_consumed":
		l.consumed[r.ActionID] = true
	case "ops_issued":
		l.opsIssued = true
	case "instance_retiring":
		l.instance = InstanceRetiring
	case "instance_retired":
		l.instance = InstanceRetired
	}
}

func (l *Ledger) ensureJobLocked(id string) *jobState {
	if j, ok := l.jobs[id]; ok {
		return j
	}
	j := &jobState{Protocol: JobOpen, Actions: map[string]string{}, ActionName: map[string]string{}, Outcomes: map[string]string{}}
	l.jobs[id] = j
	return j
}

func (l *Ledger) appendLocked(kind, jobID, actionID, state, evidence string, drain DrainResult) error {
	return l.appendRecordLocked(kind, jobID, actionID, state, "", evidence, drain)
}

func (l *Ledger) appendActionLocked(kind, jobID, actionID, state, outcome, evidence string) error {
	return l.appendRecordLocked(kind, jobID, actionID, state, outcome, evidence, DrainResult{})
}

func (l *Ledger) appendRecordLocked(kind, jobID, actionID, state, outcome, evidence string, drain DrainResult) error {
	r := Record{Seq: uint64(len(l.records) + 1), PrevHash: l.lastHash, Kind: kind, At: time.Now().UTC(), InstanceID: l.instanceID, JobID: jobID, ActionID: actionID, State: state, Outcome: outcome, Evidence: evidence, OpsIssued: kind == "ops_issued", Drain: drain}
	r.Hash = recordHash(r)
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if l.poisoned {
		return ErrPersistence
	}
	line := append(b, '\n')
	n, err := l.file.Write(line)
	if err != nil || n != len(line) {
		l.poisoned = true
		if err == nil {
			err = io.ErrShortWrite
		}
		return fmt.Errorf("%w: WAL write: %v", ErrPersistence, err)
	}
	if err := l.file.Sync(); err != nil {
		l.poisoned = true
		return fmt.Errorf("%w: WAL fsync: %v", ErrPersistence, err)
	}
	l.apply(&r)
	l.lastHash = r.Hash
	if kind == "ops_issued" && l.issuedMarker != "" {
		if err := writeIssuedMarker(l.issuedMarker); err != nil {
			l.poisoned = true
			return fmt.Errorf("%w: ops-issued marker: %v", ErrPersistence, err)
		}
	}
	return nil
}

func recordHash(r Record) string {
	r.Hash = ""
	b, _ := json.Marshal(r)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// EnsureJob opens a job's protocol state. It is idempotent.
func (l *Ledger) EnsureJob(jobID string) error {
	if !safeID(jobID) {
		return fmt.Errorf("invalid job id")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return ErrClosed
	}
	if l.poisoned {
		return ErrPersistence
	}
	if l.instance != InstanceActive {
		return ErrClosed
	}
	if j, ok := l.jobs[jobID]; ok && j.Protocol != JobOpen {
		return ErrClosed
	}
	if _, ok := l.jobs[jobID]; ok {
		return nil
	}
	return l.appendLocked("job_open", jobID, "", JobOpen, "", DrainResult{})
}

// IssueTicket sets the monotonic ops-issued bit before signing anything. The
// four crash windows therefore reduce to: before the fsync no ticket exists;
// after it every restart must reconcile the ledger.
func (l *Ledger) IssueTicket(jobID, action string, ttl time.Duration) (string, error) {
	if !safeID(jobID) || action == "" || ttl <= 0 || ttl > 24*time.Hour {
		return "", fmt.Errorf("invalid ticket request")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return "", ErrClosed
	}
	if l.poisoned {
		return "", ErrPersistence
	}
	if l.instance != InstanceActive {
		return "", ErrClosed
	}
	j, ok := l.jobs[jobID]
	if !ok || j.Protocol != JobOpen {
		return "", ErrClosed
	}
	if !l.opsIssued {
		if err := l.appendLocked("ops_issued", "", "", "", "first ticket issuance", DrainResult{}); err != nil {
			return "", err
		}
	}
	return NewTicket(l.secret, l.instanceID, jobID, action, ttl)
}

// Prepare verifies and consumes a ticket, then durably records PREPARED. The
// returned lease must be confirmed, cancelled or marked unresolved; a crash
// instead leaves an action that recovery marks UNRESOLVED.
func (l *Ledger) Prepare(raw string) (*Lease, error) {
	return l.PrepareForJob("", raw, "")
}

// PrepareForJob adds the socket identity and optional canonical action check to
// Prepare. A ticket copied from job A to job B therefore cannot be admitted on
// B's socket, even though its HMAC is valid.
func (l *Ledger) PrepareForJob(jobID, raw, expectedAction string) (*Lease, error) {
	ticket, err := ParseTicket(l.secret, raw)
	if err != nil {
		return nil, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil, ErrClosed
	}
	if l.poisoned {
		return nil, ErrPersistence
	}
	if l.instance != InstanceActive {
		return nil, ErrClosed
	}
	if ticket.InstanceID != l.instanceID || (jobID != "" && ticket.JobID != jobID) {
		return nil, ErrInvalidTicket
	}
	if expectedAction != "" && ticket.Action != expectedAction {
		return nil, ErrInvalidTicket
	}
	if l.consumed[ticket.ActionID] {
		return nil, ErrTicketConsumed
	}
	if expectedAction == "" && managedAction(ticket.Action) {
		return nil, fmt.Errorf("%w: typed action requires its gateway executor", ErrActionRejected)
	}
	j, ok := l.jobs[ticket.JobID]
	if !ok || j.Protocol != JobOpen {
		return nil, ErrClosed
	}
	if err := l.appendLocked("ticket_consumed", ticket.JobID, ticket.ActionID, "", "", DrainResult{}); err != nil {
		return nil, err
	}
	if err := l.appendLocked("action_prepared", ticket.JobID, ticket.ActionID, ActionPrepared, ticket.Action, DrainResult{}); err != nil {
		return nil, err
	}
	return &Lease{ledger: l, actionID: ticket.ActionID, jobID: ticket.JobID}, nil
}

// RejectTicket consumes a matching ticket and records a durable refusal without
// creating a PREPARED action or submitting a host job. It is used for whitelist
// failures so a rejected ticket cannot be replayed after an audit decision.
func (l *Ledger) RejectTicket(jobID, raw, reason string) error {
	if strings.TrimSpace(reason) == "" {
		return fmt.Errorf("rejection reason is required")
	}
	ticket, err := ParseTicket(l.secret, raw)
	if err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return ErrClosed
	}
	if l.poisoned {
		return ErrPersistence
	}
	if l.instance != InstanceActive {
		return ErrClosed
	}
	if ticket.InstanceID != l.instanceID || ticket.JobID != jobID {
		return ErrInvalidTicket
	}
	if l.consumed[ticket.ActionID] {
		return ErrTicketConsumed
	}
	j, ok := l.jobs[jobID]
	if !ok || j.Protocol != JobOpen {
		return ErrClosed
	}
	if err := l.appendLocked("ticket_consumed", jobID, ticket.ActionID, "", "", DrainResult{}); err != nil {
		return err
	}
	return l.appendActionLocked("action_rejected", jobID, ticket.ActionID, ActionCancelled, string(OutcomeRejected), reason)
}

// Lease is one admitted action. Complete and Cancel are idempotent for an
// ack lost after the terminal WAL record was fsynced.
type Lease struct {
	ledger   *Ledger
	actionID string
	jobID    string
}

func (l *Lease) Complete(evidence string) error {
	return l.CompleteOutcome(OutcomeSuccess, evidence)
}

// CompleteOutcome records a deterministic success, failure or skip while
// keeping the action in the confirmed drain bucket.
func (l *Lease) CompleteOutcome(outcome JobOutcome, evidence string) error {
	if outcome != OutcomeSuccess && outcome != OutcomeFailed && outcome != OutcomeSkipped {
		return fmt.Errorf("invalid confirmed outcome %q", outcome)
	}
	return l.ledger.finish(l.actionID, l.jobID, ActionConfirmed, string(outcome), evidence)
}

func (l *Lease) Cancel(evidence string) error {
	return l.ledger.finish(l.actionID, l.jobID, ActionCancelled, string(OutcomeRejected), evidence)
}

// Unresolve records that the protocol ended without evidence that the host
// execution domain stopped. It is intentionally not a successful terminal ack.
func (l *Lease) Unresolve(evidence string) error {
	return l.ledger.finish(l.actionID, l.jobID, ActionUnresolved, string(OutcomeUnresolved), evidence)
}

func (l *Ledger) finish(actionID, jobID, state, outcome, evidence string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return ErrClosed
	}
	if l.poisoned {
		return ErrPersistence
	}
	return l.finishLocked(actionID, jobID, state, outcome, evidence)
}

func (l *Ledger) finishLocked(actionID, jobID, state, outcome, evidence string) error {
	if current := l.actions[actionID]; current == state {
		return nil
	} else if current != ActionPrepared {
		return fmt.Errorf("action %s cannot move from %s to %s", actionID, current, state)
	}
	kind := "action_confirmed"
	if state == ActionCancelled {
		kind = "action_cancelled"
	} else if state == ActionUnresolved {
		kind = "action_unresolved"
	}
	return l.appendActionLocked(kind, jobID, actionID, state, outcome, evidence)
}

// CompleteAction finishes an action on its bound job socket. The job match is
// checked before any state transition, so one job cannot acknowledge another.
func (l *Ledger) CompleteAction(jobID, actionID, state, evidence string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return ErrClosed
	}
	if l.poisoned {
		return ErrPersistence
	}
	job := l.jobs[jobID]
	if job == nil {
		return fmt.Errorf("unknown job %s", jobID)
	}
	if _, ok := job.Actions[actionID]; !ok {
		return fmt.Errorf("action %s does not belong to job %s", actionID, jobID)
	}
	if state != ActionConfirmed && state != ActionCancelled {
		return fmt.Errorf("invalid completion state")
	}
	if managedAction(job.ActionName[actionID]) {
		return fmt.Errorf("%w: typed action requires its gateway executor", ErrActionRejected)
	}
	return l.finishLocked(actionID, jobID, state, "", evidence)
}

// MarkUnresolved is the job-socket acknowledgement used when a worker loses
// contact with the host executor. It cannot be used for another job's action.
func (l *Ledger) MarkUnresolved(jobID, actionID, evidence string) error {
	if strings.TrimSpace(evidence) == "" {
		return fmt.Errorf("unresolved evidence is required")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return ErrClosed
	}
	if l.poisoned {
		return ErrPersistence
	}
	job := l.jobs[jobID]
	if job == nil {
		return fmt.Errorf("unknown job %s", jobID)
	}
	if _, ok := job.Actions[actionID]; !ok {
		return fmt.Errorf("action %s does not belong to job %s", actionID, jobID)
	}
	if managedAction(job.ActionName[actionID]) {
		return fmt.Errorf("%w: typed action requires its gateway executor", ErrActionRejected)
	}
	return l.finishLocked(actionID, jobID, ActionUnresolved, string(OutcomeUnresolved), evidence)
}

// JobProtocol reports the current protocol state for socket lifecycle checks.
func (l *Ledger) JobProtocol(jobID string) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if j := l.jobs[jobID]; j != nil {
		return j.Protocol
	}
	return ""
}

// TerminalJob closes admission first, waits for PREPARED actions to reach a
// terminal record, checks the local execution domain, and persists the drain
// result. UNRESOLVED is carried in the result and blocks retirement, not the
// job's terminal protocol record.
func (l *Ledger) TerminalJob(ctx context.Context, jobID string, domainEmpty func() (bool, error)) (DrainResult, error) {
	if err := l.BeginTerminal(jobID); err != nil {
		return DrainResult{}, err
	}
	return l.DrainTerminal(ctx, jobID, domainEmpty)
}

// BeginTerminal durably closes a job's admission before any socket is closed.
func (l *Ledger) BeginTerminal(jobID string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed || l.instance == InstanceRetired {
		return ErrClosed
	}
	if l.poisoned {
		return ErrPersistence
	}
	j, ok := l.jobs[jobID]
	if !ok {
		return fmt.Errorf("unknown job %s", jobID)
	}
	if j.Protocol == JobTerminal {
		return nil
	}
	if j.Protocol == JobOpen {
		return l.appendLocked("job_closing", jobID, "", JobClosing, "", DrainResult{})
	}
	return nil
}

// DrainTerminal waits for a job whose admission is already CLOSING.
func (l *Ledger) DrainTerminal(ctx context.Context, jobID string, domainEmpty func() (bool, error)) (DrainResult, error) {
	l.mu.Lock()
	if l.closed || l.instance == InstanceRetired {
		l.mu.Unlock()
		return DrainResult{}, ErrClosed
	}
	if l.poisoned {
		l.mu.Unlock()
		return DrainResult{}, ErrPersistence
	}
	j, ok := l.jobs[jobID]
	if !ok {
		l.mu.Unlock()
		return DrainResult{}, fmt.Errorf("unknown job %s", jobID)
	}
	if j.Protocol == JobTerminal {
		result := j.Drain
		l.mu.Unlock()
		return result, nil
	}
	if j.Protocol == JobOpen {
		if err := l.appendLocked("job_closing", jobID, "", JobClosing, "", DrainResult{}); err != nil {
			l.mu.Unlock()
			return DrainResult{}, err
		}
	}
	l.mu.Unlock()
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		l.mu.Lock()
		pending := false
		for _, state := range j.Actions {
			if state == ActionPrepared {
				pending = true
			}
		}
		l.mu.Unlock()
		if !pending {
			break
		}
		select {
		case <-ctx.Done():
			return DrainResult{}, ctx.Err()
		case <-ticker.C:
		}
	}
	empty, err := domainEmpty()
	if err != nil || !empty {
		if err == nil {
			err = ErrDomainNotEmpty
		}
		return DrainResult{}, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if j.Protocol == JobTerminal {
		return j.Drain, nil
	}
	result := l.drainLocked(jobID)
	if err := l.appendLocked("job_terminal", jobID, "", JobTerminal, "", result); err != nil {
		return DrainResult{}, err
	}
	return result, nil
}

func (l *Ledger) drainLocked(jobID string) DrainResult {
	var d DrainResult
	for id, state := range l.jobs[jobID].Actions {
		switch state {
		case ActionConfirmed:
			d.Confirmed++
			switch l.jobs[jobID].Outcomes[id] {
			case string(OutcomeFailed):
				d.Failed++
			case string(OutcomeSkipped):
				d.Skipped++
			}
		case ActionCancelled:
			d.Cancelled++
		case ActionUnresolved:
			d.Unresolved = append(d.Unresolved, id)
		}
	}
	sort.Strings(d.Unresolved)
	return d
}

// Reconcile is the only legal exit from UNRESOLVED. Evidence is mandatory and
// the transition remains in the WAL forever.
func (l *Ledger) Reconcile(actionID, state, evidence string) error {
	if state != ActionConfirmed && state != ActionCancelled {
		return fmt.Errorf("reconciliation target must be confirmed or cancelled")
	}
	if strings.TrimSpace(evidence) == "" {
		return fmt.Errorf("reconciliation evidence is required")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed || l.instance == InstanceRetired {
		return ErrClosed
	}
	if l.poisoned {
		return ErrPersistence
	}
	jobID := ""
	for id, j := range l.jobs {
		if _, ok := j.Actions[actionID]; ok {
			jobID = id
			break
		}
	}
	if l.actions[actionID] == state {
		return nil
	}
	if l.actions[actionID] != ActionUnresolved {
		return fmt.Errorf("action %s is not unresolved", actionID)
	}
	return l.appendActionLocked("action_reconciled", jobID, actionID, state, "reconciled", evidence)
}

// Retire permanently closes the old id. It refuses to produce a migration
// proof while any action is unresolved or the local domain is non-empty.
func (l *Ledger) Retire(ctx context.Context, domainEmpty func() (bool, error)) (MigrationProof, error) {
	if err := l.BeginRetire(); err != nil {
		return MigrationProof{}, err
	}
	return l.FinishRetire(ctx, domainEmpty)
}

// BeginRetire permanently closes admission before the server closes sockets.
func (l *Ledger) BeginRetire() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed || l.instance == InstanceRetired {
		return ErrClosed
	}
	if l.poisoned {
		return ErrPersistence
	}
	if l.instance == InstanceActive {
		return l.appendLocked("instance_retiring", "", "", InstanceRetiring, "", DrainResult{})
	}
	return nil
}

// FinishRetire waits for unresolved evidence and domain emptiness, then
// publishes the migration proof.
func (l *Ledger) FinishRetire(ctx context.Context, domainEmpty func() (bool, error)) (MigrationProof, error) {
	l.mu.Lock()
	if l.poisoned {
		l.mu.Unlock()
		return MigrationProof{}, ErrPersistence
	}
	if l.instance == InstanceRetired {
		proof := MigrationProof{InstanceID: l.instanceID, LedgerHash: l.lastHash, RetiredAt: l.records[len(l.records)-1].At}
		l.mu.Unlock()
		return proof, nil
	}
	if l.instance == InstanceActive {
		if err := l.appendLocked("instance_retiring", "", "", InstanceRetiring, "", DrainResult{}); err != nil {
			l.mu.Unlock()
			return MigrationProof{}, err
		}
	}
	l.mu.Unlock()
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		l.mu.Lock()
		blocked := len(l.unresolvedLocked()) != 0 || l.preparedLocked()
		l.mu.Unlock()
		if !blocked {
			break
		}
		select {
		case <-ctx.Done():
			return MigrationProof{}, ctx.Err()
		case <-ticker.C:
		}
	}
	empty, err := domainEmpty()
	if err != nil || !empty {
		if err == nil {
			err = ErrDomainNotEmpty
		}
		return MigrationProof{}, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.instance == InstanceRetired {
		return MigrationProof{InstanceID: l.instanceID, LedgerHash: l.lastHash, RetiredAt: l.records[len(l.records)-1].At}, nil
	}
	if len(l.unresolvedLocked()) != 0 {
		return MigrationProof{}, ErrUnresolved
	}
	if err := l.appendLocked("instance_retired", "", "", InstanceRetired, "", DrainResult{}); err != nil {
		return MigrationProof{}, err
	}
	return MigrationProof{InstanceID: l.instanceID, LedgerHash: l.lastHash, RetiredAt: time.Now().UTC()}, nil
}

func (l *Ledger) preparedLocked() bool {
	for _, state := range l.actions {
		if state == ActionPrepared {
			return true
		}
	}
	return false
}

func (l *Ledger) unresolvedLocked() []string {
	var out []string
	for id, state := range l.actions {
		if state == ActionUnresolved {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

// MigrationProof is the prerequisite for initializing a new instance id.
type MigrationProof struct {
	InstanceID string    `json:"instance_id"`
	LedgerHash string    `json:"ledger_hash"`
	RetiredAt  time.Time `json:"retired_at"`
}

// Status is a read-only snapshot for ctl/doctor.
type Status struct {
	InstanceID string
	Instance   string
	OpsIssued  bool
	Records    int
	LastHash   string
	Jobs       map[string]string
	Unresolved []string
}

func (l *Ledger) Status() Status {
	l.mu.Lock()
	defer l.mu.Unlock()
	s := Status{InstanceID: l.instanceID, Instance: l.instance, OpsIssued: l.opsIssued, Records: len(l.records), LastHash: l.lastHash, Jobs: map[string]string{}, Unresolved: l.unresolvedLocked()}
	for id, j := range l.jobs {
		s.Jobs[id] = j.Protocol
	}
	return s
}

// OpsIssued reports the monotonic bit.
func (l *Ledger) OpsIssued() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.opsIssued
}

// Close releases the writer lock. State remains recoverable from the WAL.
func (l *Ledger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil
	}
	l.closed = true
	syncErr := l.file.Sync()
	closeErr := l.file.Close()
	lockErr := l.lockFile.Close()
	if syncErr != nil {
		return syncErr
	}
	if closeErr != nil {
		return closeErr
	}
	return lockErr
}

func managedAction(action string) bool {
	return strings.HasPrefix(action, "systemd/") || strings.HasPrefix(action, "script/")
}

func safeID(id string) bool {
	return id != "" && len(id) <= 128 && !strings.ContainsAny(id, "/\\\x00") && id != "." && id != ".."
}

// SetIssuedMarker configures the manager-visible monotonic marker. It must be
// called before serving requests.
func (l *Ledger) SetIssuedMarker(path string) { l.issuedMarker = path }

func writeIssuedMarker(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte("true\n"), 0o600); err != nil {
		return err
	}
	f, err := os.Open(tmp)
	if err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	if err := d.Sync(); err != nil {
		_ = d.Close()
		return err
	}
	return d.Close()
}
