// Package supervisor runs a single agy process on behalf of agy-mcp and writes
// the exit-code sentinel, so a job survives the death of the manager.
package supervisor

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/tphakala/agy-mcp/v2/internal/config"
	"github.com/tphakala/agy-mcp/v2/internal/jobstore"
	"github.com/tphakala/agy-mcp/v2/internal/opsd"
	"github.com/tphakala/agy-mcp/v2/internal/policy"
	"github.com/tphakala/agy-mcp/v2/internal/proc"
	"github.com/tphakala/agy-mcp/v2/internal/wslock"
)

// killGrace is how long the supervisor waits after SIGTERM before escalating to
// SIGKILL when terminating the agy process group on cancel or timeout. Run
// passes it to run; a test injects a smaller grace to exercise the escalation
// without a 10s wait.
const killGrace = 10 * time.Second

// fallbackTimeout bounds a job whose meta records a non-positive timeout (a
// misconfigured DefaultTimeout, or an old meta). The hard-timeout contract is
// that the run is always bounded; without this a zero timeout would leave the
// deadline disabled and cmd.Wait could block forever on a hung agy.
const fallbackTimeout = time.Hour

// refusalReapGrace bounds how long the supervisor waits for a refused worker
// to exit after the handshake's EOF (which the wrapper answers with an
// immediate exit 125) before escalating to SIGKILL on the worker's session.
const refusalReapGrace = 5 * time.Second

// drainGrace bounds how long the supervisor waits, after agy has been reaped,
// for the stdout stream to reach EOF on its own.
//
// EOF needs every holder of the write end to close it, and agy's descendants
// inherit that descriptor. A descendant that outlived the process group (it
// called setsid, or the group kill could not reach it) holds the pipe open
// indefinitely, which without this bound would stall the exit-code sentinel and
// strand the job in `running` forever. agy's own conversation-cache daemon is a
// documented example of a process that outlives a print run.
//
// It is generous because it is only ever paid in that abnormal case: with no
// lingering descendant the pipe is already closed by the time Wait returns.
const drainGrace = 5 * time.Second

// outputFormatFlag and streamJSONFormat are agy's print-mode output selector.
// They are duplicated from the manager's arg builder rather than shared: the
// supervisor's whole reason for re-checking them is that it may be reading a
// meta.json some OTHER build of agy-mcp wrote, so it cannot assume that build
// spelled them the same way it does.
const (
	outputFormatFlag = "--output-format"
	streamJSONFormat = "stream-json"
)

// ensureStreamJSON guarantees agy is asked for the event stream this supervisor
// knows how to decode, appending the flag when the job's persisted args lack it.
//
// This is the guard for an in-place binary upgrade. The supervisor is the same
// agy-mcp binary re-executed as `agy-mcp run-job <dir>`, so replacing the binary
// while a server is live pairs an OLD manager with a NEW supervisor: the manager
// writes args with no --output-format, agy prints plain text, and every line
// fails to decode, leaving an empty result the manager reports as a clean, empty
// success. Appending the flag here makes the supervisor self-sufficient instead
// of trusting args written by a build it cannot see.
//
// The args are copied rather than appended in place: they come from the caller's
// Meta and must not be mutated.
func ensureStreamJSON(args []string) []string {
	if selectsOutputFormat(args) {
		return args
	}
	out := make([]string, 0, len(args)+2)
	out = append(out, args...)
	return append(out, outputFormatFlag, streamJSONFormat)
}

// selectsOutputFormat reports whether args already choose an output format, in
// either spelling the Go flag package accepts: a separate value
// ("--output-format stream-json") or an inline one ("--output-format=json").
// Matching only the separate form would append a second flag to an inline one,
// and since the flag package takes the last occurrence that would silently
// override a format the caller chose deliberately.
func selectsOutputFormat(args []string) bool {
	return slices.ContainsFunc(args, func(a string) bool {
		return a == outputFormatFlag || strings.HasPrefix(a, outputFormatFlag+"=")
	})
}

// markStreamJSON records, before agy is even started, that this run is being
// driven through the stream-json event format.
//
// It is the durable half of ensureStreamJSON. That function may have just
// appended the flag to a COPY of args an older manager persisted, and the
// upgrade is deliberately never written back to meta.json: the manager rewrites
// meta.json right after spawning this supervisor, to record the PID it needs for
// liveness and cancel, so a second writer here would race that update and could
// leave the job untrackable. progress.json has exactly one writer, this process,
// which is why the marker goes here instead.
//
// Writing it now rather than on the first decoded event is what closes the gap.
// The manager asks "was this a stream-json run?" to tell a run that was cut
// short from a job an older build wrote, and answers it from the persisted args
// first, falling back to whether a progress file exists. An upgraded job's args
// say no; a run whose agy emitted no events at all had no progress file either,
// so it read as legacy and its empty output was reported as a complete answer
// rather than a cut-short one. A marker written at spawn time exists for every
// run this supervisor drives, whether or not agy ever says anything.
//
// The empty Progress it writes is what every reader already handles: the
// conversation id and step type are absent until the stream supplies them, which
// is exactly the state a job is in before agy starts.
//
// It is written only for a run actually being driven through stream-json.
// ensureStreamJSON leaves args alone when they already choose a format, so a
// job asking for --output-format=json is exec'd as JSON and gets no marker: a
// marker there would be a claim about a stream that is never produced.
//
// Withholding it loses the manager nothing, because such a job names a format
// in its persisted args and is recognized by that signal instead. Note what it
// does NOT rescue, though: this supervisor decodes stdout as an event stream
// unconditionally, so a job running under any other format has its output
// dropped by the decoder and reports an empty, partial result. Nothing here can
// fix that, and nothing in production reaches it, since the manager's arg
// builder only ever emits stream-json; it would take a hand-written meta.json
// or a foreign build. Forcing stream-json over an explicit choice, or refusing
// the job outright, are the two real options if that ever stops being true.
//
// The write replaces the file rather than merging into it, so it has to happen
// before the stream drain starts. After that, consumeStream owns the file and
// an overwrite here would erase the conversation id it recorded.
//
// Failure is not fatal. The marker only sharpens a heuristic that still has the
// persisted args and the result payload to fall back on, and refusing to run
// the job over it would trade a narrow misreport for a total one. It is noted
// on the captured stderr rather than swallowed; note that the note lands at the
// HEAD of that file, before agy writes a byte, so a run whose agy is loud on
// stderr pushes it outside the tail the manager reports. In practice the branch
// is close to unreachable: this write and the exit-code sentinel go through the
// same helper into the same directory, so a failure here means the sentinel
// fails too and the job is classified by the recovery path, which never
// consults the marker at all.
func markStreamJSON(jobDir string, errW io.Writer) {
	if err := jobstore.WriteProgressDir(jobDir, jobstore.Progress{UpdatedAt: time.Now().UTC()}); err != nil {
		_, _ = fmt.Fprintf(errW, "\nagy-mcp: could not record the stream-json marker: %v\n", err)
	}
}

// selectsStreamJSON reports whether args ask agy for the event stream this
// supervisor decodes, in either spelling the Go flag package accepts. It is the
// narrow question markStreamJSON needs, where selectsOutputFormat asks the wide
// one ("did the caller choose ANY format, so ensureStreamJSON must not append").
//
// The LAST occurrence decides, matching agy's own flag parsing, so a repeated
// flag is read the way agy will read it rather than the way it is written.
// ensureStreamJSON never produces a repeat, since it appends only when no
// format is present at all, but these args can come from a meta.json some other
// build wrote, which is the whole reason this supervisor re-checks them.
func selectsStreamJSON(args []string) bool {
	selected := ""
	for i, a := range args {
		switch {
		case a == outputFormatFlag && i+1 < len(args):
			selected = args[i+1]
		case strings.HasPrefix(a, outputFormatFlag+"="):
			selected = strings.TrimPrefix(a, outputFormatFlag+"=")
		}
	}
	return selected == streamJSONFormat
}

// effectiveTimeout floors a non-positive job timeout to fallbackTimeout so the
// hard timeout always fires.
func effectiveTimeout(d time.Duration) time.Duration {
	if d <= 0 {
		return fallbackTimeout
	}
	return d
}

// closed reports whether ch is already closed, without blocking.
func closed(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

// safeWorkerJobID guards the one job-id value handed to the generated
// wrapper for the ops socket bind. Ids come from the job store and are
// already restricted, but this supervisor may be reading a meta.json some
// other build wrote, so the value is re-checked before it reaches the
// wrapper's shell (the bind target is built from it).
func safeWorkerJobID(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	for _, r := range id {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '-', r == '_':
		default:
			return false
		}
	}
	return true
}

// resolveExitCode applies the supervisor's termination overrides to the raw exit
// code derived from agy's wait status. A supervisor-initiated termination keeps
// its own meaning even when it escalated to SIGKILL: agy that ignores SIGTERM and
// is then SIGKILLed dies with signal 9 (raw 137), but the job was timed out or
// cancelled, not crashed, so it must report ExitTimeout or ExitSIGTERM rather
// than the raw signal failure. agy also handles SIGTERM itself: MEASURED against
// agy 1.5.3, a SIGTERM delivered during a foreground command makes agy write an
// ERROR result (error "interrupted", finished_reason interrupted) and exit 1,
// which arrives here with waitFailed true and so still reports the cancel (or the
// timeout). A natural exit (waitFailed false, which means agy exited 0, or
// neither flag set) keeps its raw code. Timeout takes precedence; in practice only
// one flag is ever set.
func resolveExitCode(raw int, waitFailed, timedOut, cancelled bool) int {
	if !waitFailed {
		return raw
	}
	switch {
	case timedOut:
		return jobstore.ExitTimeout
	case cancelled:
		return jobstore.ExitSIGTERM
	}
	return raw
}

// Run executes the agy process described by jobDir/meta.json. It captures
// stdout to jobDir/out and stderr to jobDir/err, redirects agy stdin from
// /dev/null, and writes jobDir/exit_code on completion (including on cancel).
// Run returns an error only for setup failures, not for a non-zero agy exit.
func Run(jobDir string) error {
	return run(jobDir, killGrace, drainGrace)
}

// run is Run with an injectable SIGTERM->SIGKILL grace, so a test can exercise
// the escalation without the 10s production wait. Passing grace as a parameter
// (rather than mutating a package global) keeps the timer goroutine's read
// race-free.
func run(jobDir string, grace, drainWait time.Duration) error {
	if !proc.Supported {
		// Job supervision is implemented on Linux and macOS (process groups) and
		// Windows (Job Objects). On other platforms the proc stubs cannot terminate
		// agy, so the hard timeout would "fire" without killing anything and Run
		// would block in cmd.Wait forever. Refuse here, matching StartJob's guard on
		// the manager side.
		return proc.ErrUnsupported
	}
	m, err := jobstore.LoadDir(jobDir)
	if err != nil {
		return err
	}
	// Every exit path closes an ops job's protocol, including setup/spawn
	// failures before a worker group exists (the daemon treats a missing group
	// as empty). Normal terminal drain marks this done explicitly.
	opsTerminalDone := false
	if m.OpsdSocket != "" {
		defer func() {
			if opsTerminalDone {
				return
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_, err := opsd.NewClient(m.OpsdSocket).TerminalJob(ctx, m.ID)
			cancel()
			if err != nil {
				log.Printf("job %s: deferred ops terminal drain: %v", m.ID, err)
			}
		}()
	}

	// The baseline audit trail (design section 4.4-5): phases accumulate and
	// the trail is rewritten at each close point, always before the exit
	// sentinel - the completion signal a manager polls must be the last thing
	// the job dir gains.
	trail := auditTrail{JobID: m.ID, Started: time.Now().UTC()}

	// The workspace lock (design section 4.4-2): the supervisor holds it for
	// the job's whole lifetime, so a manager crash cannot drop a running
	// job's claim (W0-6b). Read-only tiers take LOCK_SH (shared holders
	// coexist); write and ops take LOCK_EX. Contention is a refusal, not a
	// wait: the wslock_busy marker plus the ExitWsLockBusy sentinel turn this
	// job into a failed status whose reason classifies from the marker. Jobs
	// with no recorded access (the v1 read-only shape) take no lock machinery
	// at all, so a v1 deployment's supervisor behavior is unchanged.
	if m.Access != "" {
		lockMode := wslock.ModeShared
		if m.Access == string(policy.AccessWorkspaceWrite) || m.Access == string(policy.AccessOps) {
			lockMode = wslock.ModeExclusive
		}
		stateDir := filepath.Dir(filepath.Dir(jobDir))
		unlock, lockErr := wslock.TryLock(stateDir, lockMode)
		if lockErr != nil {
			_ = jobstore.WriteWsLockBusyDir(jobDir)
			_ = jobstore.WriteExitCodeDir(jobDir, jobstore.ExitWsLockBusy)
			return fmt.Errorf("workspace lock: %w", lockErr)
		}
		defer unlock()
		holder := wslock.Holder{
			JobID: m.ID, Mode: lockMode,
			SupervisorPID: os.Getpid(),
		}
		if ticks, ok := selfStartTimeTicks(); ok {
			holder.SupervisorTicks = ticks
		}
		holder.BootID = selfBootID()
		// armed: the worker exists only after cmd.Start, and the running state
		// is recorded there; a holder still armed past a dead supervisor means
		// the worker never reached the barrier (the sweep removes it).
		holder.WorkerState = wslock.WorkerArmed
		if err := wslock.WriteHolder(stateDir, holder); err != nil {
			return fmt.Errorf("record holder: %w", err)
		}
		defer wslock.RemoveHolder(stateDir, m.ID)
		trail.phase("armed")
	}

	// Arm cancel detection first, before opening the job files and starting agy. A
	// cancel (SIGTERM on Linux, a sentinel file on Windows) arriving during this
	// startup window would otherwise be missed, leaving agy with nobody to
	// terminate it, the timeout unenforced, and no sentinel written. waitForCancel
	// holds an early cancel (a buffered signal, or a file that persists), so it is
	// not lost. Arming it before the job files are created also makes their
	// existence a sound readiness barrier for tests: once out/err exist, cancel is
	// already armed.
	cancel, external, stopCancel := waitForCancel(jobDir)
	defer stopCancel()

	// 0600: out/err capture full agy output, which often embeds source code, so
	// they must not be readable by other users on a multi-user host. os.Create would
	// use 0666 (umask-reduced), so open them explicitly owner-only instead.
	outF, err := os.OpenFile(jobstore.OutPath(jobDir), os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = outF.Close() }()
	errF, err := os.OpenFile(jobstore.ErrPath(jobDir), os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = errF.Close() }()
	devnull, err := os.Open(os.DevNull)
	if err != nil {
		return err
	}
	defer func() { _ = devnull.Close() }()

	// A job with an ownership record is a protected job: the manager writes
	// that record only under a protected profile (see internal/manager/policy.go).
	// Two extra controls hang off it, both control-plane protections the
	// supervisor applies locally so the invariant does not depend on the
	// manager's runtime state: the worker environment is reduced to the strict
	// allowlist, and the captured output is capped so a stuck or flooding
	// worker cannot fill the control plane's disk.
	var outW, errW io.Writer = outF, errF
	_, ownershipErr := os.Stat(jobstore.OwnershipPath(jobDir))
	protectedJob := ownershipErr == nil
	if protectedJob {
		outW = &cappedWriter{w: outF, remaining: protectedOutputCap}
		errW = &cappedWriter{w: errF, remaining: protectedOutputCap}
	}

	// Resolve the args once and reuse them, so the marker below is decided from
	// exactly what agy is being run with rather than from a second guess at it.
	args := ensureStreamJSON(m.Args)
	cmd := exec.Command(m.AgyPath, args...)
	// The cwd the worker view spells (the pi profile's /workspace/...) does not
	// exist in the control plane's namespace, which binds the snapshot at the
	// neutral /snapshot rather than at /workspace (deploy/launch-pi.sh). Executing
	// with such a Dir fails ENOENT before the wrapper ever runs, surfacing as a
	// silent 127 spawn_failed (MEASURED 2026-12-03 on the live deployment). When
	// the cwd is not stat'able here, spawn from the inherited directory and hand
	// the worker view to the generated wrapper through AGY_WORKER_CWD, which the
	// wrapper cds into inside the worker namespace; agy's getcwd then still
	// returns the worker-view path its cache and rules keying expects.
	cmd.Dir = m.Cwd
	workerCwdMissing := false
	if _, err := os.Stat(m.Cwd); err != nil {
		workerCwdMissing = true
		cmd.Dir = ""
	}
	// SanitizeEnv strips the agy-mcp control-plane variables (the bearer token
	// above all) before agy, its tools, its hooks and its MCP plugins see the
	// environment. The manager already sanitized what it handed this process;
	// filtering again keeps the invariant local to the spawner instead of
	// trusting every future caller to remember it. A protected job goes one
	// step further: the environment is the strict allowlist, so nothing the
	// control plane holds beyond HOME/PATH/locale/proxy reaches the worker.
	cmd.Env = config.SanitizeEnv(os.Environ()) // agy needs HOME/PATH and its OAuth/API credentials
	if protectedJob {
		cmd.Env = config.SanitizeEnvStrict(os.Environ())
	}
	if protectedJob && m.Access != "" {
		// Wrapper-only consumer: it selects the root RO/RW bind and unsets
		// this variable before agy execs.
		cmd.Env = append(cmd.Env, "AGY_WORKER_ACCESS="+m.Access)
	}
	if protectedJob && m.OpsdSocket != "" && m.Access == string(policy.AccessOps) && safeWorkerJobID(m.ID) {
		// Wrapper-only consumer: the generated wrapper binds the job's own
		// gateway socket from it and unsets it before agy execs. The narrow
		// agy-ops client needs no job id at all: its fixed socket is already
		// job-bound, and no other job's socket exists in the worker view.
		cmd.Env = append(cmd.Env, "AGY_WORKER_OPS_JOB_ID="+m.ID)
	}
	if workerCwdMissing {
		// Appended after the sanitizer on purpose: the worker-view cwd is the one
		// control-plane spelling the wrapper must receive, and the generated
		// wrapper is the only consumer.
		cmd.Env = append(cmd.Env, "AGY_WORKER_CWD="+m.Cwd)
	}
	// Path B session channels (managed-only): appended after the sanitizer on
	// purpose, same reasoning as the cwd above. Only the generated wrapper
	// reads them (injection source and capture destination); agy never
	// interprets them, and a job without them (every non-managed-only job,
	// and first turns) keeps today's exact behavior.
	for _, name := range []string{"AGY_SESSION_IN", "AGY_SESSION_OUT"} {
		if v := os.Getenv(name); v != "" {
			cmd.Env = append(cmd.Env, name+"="+v)
		}
	}
	cmd.Stdin = devnull
	cmd.Stderr = errW
	// agy runs with --output-format stream-json, so stdout is an event stream to
	// decode rather than text to copy. Reading it is what makes the conversation
	// id observable while the run is still going (the init event carries it) and
	// what turns an interrupted run into recoverable partial text.
	//
	// Trusted baseline capture (design section 4.4-5): after the workspace is
	// locked and the holder is armed, but before any worker can run. The
	// receipt is part of the audit trail; a failed baseline refuses the job.
	if m.ExportRoot != "" {
		receipt, captureErr := captureGeneration(m, jobDir, "baseline")
		if captureErr != nil {
			return failSpawn(jobDir, m.ID, captureErr)
		}
		trail.BaselineReceipt = receipt
		trail.phase("baseline_captured")
	}

	// The atomic cgroup spawn (design section 4.4-2): write and ops jobs on a
	// writable instance are born inside the job's delegated cgroup, so no
	// window exists in which the worker runs outside the group it is accounted
	// and reaped in. Setup failures refuse the job with ExitSpawnFail - the
	// classification the design gives a pre-run spawn problem - rather than
	// silently falling back to a migration-shaped spawn.
	rawSpawn := false
	var jobCGFile *os.File
	jobCG := ""
	var hs *handshake
	if protectedJob && (m.Access == string(policy.AccessWorkspaceWrite) || m.Access == string(policy.AccessOps)) && proc.CgroupSpawnUnsupported == nil {
		f, path, cgErr := cgroupForJob(m.ID)
		if cgErr == nil {
			hs, cgErr = newHandshake()
		}
		if cgErr != nil {
			if f != nil {
				_ = f.Close()
			}
			return failSpawn(jobDir, m.ID, fmt.Errorf("job %s: cgroup spawn setup: %w", m.ID, cgErr))
		}
		jobCGFile, jobCG = f, path
		defer func() {
			if jobCGFile != nil {
				_ = jobCGFile.Close()
			}
		}()
		rawSpawn = true
	}

	// An explicit pipe, not cmd.StdoutPipe: Wait closes a StdoutPipe as soon as it
	// reaps the process, which would truncate a drain still running on its own
	// goroutine. Owning both ends means Wait touches neither, so the drain ends
	// only on a real EOF or when this function closes the read end deliberately.
	pr, pw, err := os.Pipe()
	if err != nil {
		return err
	}
	defer func() { _ = pr.Close() }()
	cmd.Stdout = pw
	// Put agy in its own session (POSIX) or process group / job (Windows) so the
	// whole tree can be terminated together on cancel or timeout, and, on POSIX, so
	// agy has no controlling terminal. agy opens /dev/tty and puts it in raw mode at
	// startup even under --output-format stream-json; a background process group
	// doing that terminal ioctl is stopped by SIGTTOU (state T) before it emits any
	// output, so a run launched from a real terminal would otherwise hang until the
	// timeout. A detached session removes the controlling terminal, so agy runs.
	// Session setup runs on the exec path (proc.ConfigureSession setsid/Setpgid);
	// the raw spawn carries the equivalent setsid flag itself.

	proc.ConfigureSession(cmd)

	if selectsStreamJSON(args) {
		markStreamJSON(jobDir, errW)
	}

	var workerPID int
	if rawSpawn {
		// The raw spawn owns the stdio descriptors: stdout is the stream pipe's
		// write end, stderr is a fresh pipe the supervisor drains through the
		// capped writer (the cap survives, the descriptor plumbing moves), and
		// fd 3 is the handshake the generated wrapper blocks on.
		errPr, errPw, perr := os.Pipe()
		if perr != nil {
			_ = pw.Close()
			hs.closeChild()
			hs.release(false)
			_ = os.Remove(jobCG)
			return failSpawn(jobDir, m.ID, perr)
		}
		go func() {
			_, _ = io.Copy(errW, errPr)
			_ = errPr.Close()
		}()
		// fd 0 is SpawnIntoCgroup's documented plain-fork form; only the test
		// injection in cgroupForJob produces it (a nil file), never production.
		var cgFD uintptr
		if jobCGFile != nil {
			cgFD = jobCGFile.Fd()
		}
		spawnPID, serr := proc.SpawnIntoCgroup(cgFD, cmd.Path, cmd.Args, cmd.Env,
			proc.SpawnOptions{
				Dir: cmd.Dir, Setsid: true,
				Stdin: devnull, Stdout: pw, Stderr: errPw,
				ExtraDups: []proc.Dup{{From: hs.child, To: 3}},
			})
		_ = errPw.Close()
		if serr != nil {
			_ = pw.Close()
			hs.closeChild()
			hs.release(false)
			_ = os.Remove(jobCG)
			return failSpawn(jobDir, m.ID, fmt.Errorf("job %s: cgroup spawn: %w", m.ID, serr))
		}
		workerPID = spawnPID
		// The child holds its own dup of fd 3 now; the supervisor's copy would
		// only keep the pipe alive - and a refused wrapper from ever seeing
		// EOF - so drop it at once.
		hs.closeChild()
		trail.phase("spawned")
		// The pre-release gate (design section 4.0-9): the workspace state the
		// admission vetted is re-checked against the on-disk reality before
		// the worker is released. A refusal closes the handshake with EOF (the
		// wrapper never execs agy), records the degraded shape, and fails the
		// job.
		if checkErr := preReleaseChecks(m, jobDir); checkErr != nil {
			// The refusal closes the handshake with EOF: the wrapper exits 125
			// before exec'ing agy. Reap the worker and empty the delegated
			// group BEFORE the sentinel, so no child outlives the job record
			// and no live group residue is left behind. The stream pipe's
			// write end dies with the same close: the child is being reaped,
			// so nothing else holds it and the drain goroutine can reach EOF.
			_ = pw.Close()
			hs.release(false)
			reapRefusedWorker(m.ID, workerPID)
			sweepJobCgroup(jobCG)
			_ = jobstore.WriteExitCodeDir(jobDir, jobstore.ExitSpawnFail)
			trail.phase("refused")
			trail.AuditComplete = true
			trail.write(jobDir)
			return fmt.Errorf("job %s: pre-release check: %w", m.ID, checkErr)
		}
		hs.release(true) // B7 把放行点换成审计门
		trail.phase("released")
	} else {
		if err := cmd.Start(); err != nil {
			_ = pw.Close()
			return failSpawn(jobDir, m.ID, err)
		}
		workerPID = cmd.Process.Pid
		trail.phase("spawned")
	}
	// The worker is past the spawn line: record running so a dead supervisor
	// with a running holder tells the sweep the worker may still live (the
	// delegated-cgroup population check finishes that verdict, design section
	// 4.4-2).
	if m.Access != "" {
		if h, err := wslock.LoadHolder(filepath.Dir(filepath.Dir(jobDir)), m.ID); err == nil {
			h.WorkerState = wslock.WorkerRunning
			if rawSpawn {
				// The group the worker was born into; identical to
				// jobCgroupPath in production, and exact under the test
				// injection.
				h.CgroupPath = jobCG
			} else {
				h.CgroupPath = jobCgroupPath(m.ID)
			}
			_ = wslock.WriteHolder(filepath.Dir(filepath.Dir(jobDir)), h)
		}
	}
	// Drop the parent's write end now that the child holds its own, so the reader
	// sees EOF once agy and its descendants are gone. Keeping it open here would
	// hold the pipe open forever by ourselves.
	_ = pw.Close()
	// Capture a handle to agy's process tree so cancel/timeout can terminate it and
	// its descendants as a unit (kill -pgid on Linux, a Job Object on Windows).
	// killOnClose=true: if the supervisor itself dies unexpectedly, the Job Object
	// closing tears down agy and its descendants too (on Windows), rather than
	// leaking them; on Linux the flag is a no-op (a crashing supervisor orphans agy).
	var grp groupHandle
	if rawSpawn {
		// setsid in the child made pid == pgid == session id: the -pgid kills
		// reach exactly the worker tree.
		grp = rawGroupHandle{pgid: workerPID}
	} else {
		g, err := proc.Track(cmd, true)
		if err != nil {
			// Track only fails before Start, which already succeeded above; treat an
			// unexpected failure as fatal, killing agy so it cannot outlive the sentinel.
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			return failSpawn(jobDir, m.ID, err)
		}
		grp = g
	}
	defer func() { _ = grp.Close() }()

	// Terminate the agy process group on either an external SIGTERM (cancel from
	// the manager) or the hard timeout, escalating to SIGKILL after a grace
	// window. The hard timeout is the spec's guarantee that a hung agy (which can
	// stall at 0 CPU and ignore its own --print-timeout) can never block forever;
	// effectiveTimeout floors a non-positive meta timeout so the deadline always fires.
	done := make(chan struct{})
	timedOut := make(chan struct{})
	cancelled := make(chan struct{})
	externalStop := make(chan struct{})

	go func() {
		t := time.NewTimer(effectiveTimeout(m.Timeout))
		defer t.Stop()
		select {
		case <-done:
			return
		case <-cancel:
			close(cancelled) // cancel requested by the manager
		case <-external:
			close(externalStop)
			// A systemd stop of the whole unit: systemd's KillMode handles the
			// worker tree, so no Terminate here. Returning without the sentinel
			// lets the manager's restore classify the job as interrupted.
			return
		case <-t.C:
			close(timedOut)
		}
		_ = grp.Terminate(syscall.SIGTERM)
		select {
		case <-done:
		case <-time.After(grace):
			// Do not signal a process group that may have already been reaped
			// (and whose pgid could be recycled) once Wait has returned. On Windows
			// the first Terminate already hard-killed the job, so this escalation is
			// a no-op there.
			select {
			case <-done:
			default:
				_ = grp.Terminate(syscall.SIGKILL)
			}
		}
	}()

	// Drain and decode the event stream on its own goroutine. cmd.Wait closes the
	// pipe as soon as it sees the process exit, so the drain must be underway
	// before Wait is called or the stream is truncated and the terminal result
	// event is lost.
	//
	// It cannot be done inline. The read ends only when EVERY holder of the write
	// end closes it, and agy's descendants inherit that descriptor. One that
	// outlives the process group (anything that called setsid, or that the group
	// kill cannot reach) holds the pipe open forever, and an inline drain would
	// then never reach cmd.Wait, never write the exit-code sentinel, and leave the
	// job reported as running for good. Draining concurrently keeps Wait, the hard
	// timeout and the sentinel on a path no descendant can block.
	drained := make(chan streamOutcome, 1)
	go func() { drained <- consumeStream(jobDir, pr, outW) }()

	var waitErr error
	var rawCode int
	var rawWaitFailed bool
	var rawSignalTerm bool
	if rawSpawn {
		// Reap the clone3 child directly: os/exec must not be mixed with a raw
		// spawn (it waits through its own reaper). WaitPid returns the shell
		// exit-code convention already (128+signal), matching what the exec
		// path derives from its ExitError.
		code, werr := proc.WaitPid(workerPID)
		rawCode = code
		rawWaitFailed = werr != nil
		rawSignalTerm = werr == nil && code == 128+int(syscall.SIGTERM)
		waitErr = werr
	} else {
		waitErr = cmd.Wait()
	}
	close(done)

	// agy is reaped. Normally every descendant is gone too, the write end is
	// closed, and the drain has already finished or is microseconds from EOF, so
	// the first branch is taken and nothing is truncated. Only a descendant still
	// holding the inherited descriptor reaches the deadline, and then the read end
	// is closed to release the drain: whatever it decoded is kept, and the
	// exit-code sentinel gets written instead of the job hanging in `running`
	// forever.
	var outcome streamOutcome
	select {
	case outcome = <-drained:
	case <-time.After(drainWait):
		_ = pr.Close()
		outcome = <-drained
	}

	// Record what the stream reported, before the exit-code sentinel: the
	// manager treats the sentinel as the completion signal, so anything written
	// after it could be missed by a poller that observes the sentinel first.
	outcome.persist(jobDir, errW)
	// The worker (and its whole PID namespace) is reaped and the teardown has
	// had the drain wait to settle: drop the delegated group (best effort). A
	// group that still reports processes stays for the next job's pre-create
	// sweep and only costs a log line, never blocking the terminal sentinel.
	sweepJobCgroup(jobCG)

	// Classification and the terminal sentinel write live in
	// writeTerminalSentinel; it decides between the external-stop shape (no
	// sentinel, restore reports interrupted) and the recorded exit codes.
	// The exec path extracts its code and its SIGTERM-death verdict from the
	// ExitError; the raw path arrived with both already in shell convention.
	if !rawSpawn {
		// Mirror the original extraction exactly: waitErr == nil (a clean
		// reap) must leave the code at 0 with waitFailed false, because the
		// cancelled path below resolves a nil reap to ExitSIGTERM - the fake
		// agy scripts a cancel kills can reap cleanly, and that classification
		// is contract (regressed and caught by
		// TestSupervisorCancelFileWritesSIGTERMSentinel).
		if waitErr != nil {
			if ee, ok := errors.AsType[*exec.ExitError](waitErr); ok {
				rawCode = ee.ExitCode()
				if rawCode < 0 {
					rawCode = signalExitCode(ee)
				}
				rawWaitFailed = true
				rawSignalTerm = sigtermDeath(ee)
			} else {
				rawCode = 1
				rawWaitFailed = true
			}
		}
	}
	// The audit trail closes before the completion sentinel (design section
	// 4.4-5): the completion signal a manager polls is the last thing the job
	// dir gains. A trail from a job that ran is complete; the spawn-failure
	// path writes its own simplified trail (failSpawn).
	if m.OpsdSocket != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		drain, opsErr := opsd.NewClient(m.OpsdSocket).TerminalJob(ctx, m.ID)
		cancel()
		if opsErr != nil {
			trail.phase("ops_terminal_failed")
			_ = jobstore.WriteAuditIncompleteDir(jobDir)
		} else {
			opsTerminalDone = true
			trail.OpsUnresolved = drain.Unresolved
			if len(drain.Unresolved) != 0 {
				trail.phase("gateway_unresolved")
				_ = jobstore.WriteAuditIncompleteDir(jobDir)
			}
		}
	}
	closeTerminalAudit(&trail, m, jobDir)
	trail.write(jobDir)
	return writeTerminalSentinel(jobDir, rawCode, rawWaitFailed, rawSignalTerm, externalStop, timedOut, cancelled)
}

// writeTerminalSentinel applies the supervisor's termination overrides and
// writes the exit-code sentinel that marks the job terminal. An external stop
// returns without the sentinel on purpose: no sentinel means the restore path
// classifies the job as interrupted, per the Phase 1 restart rule that a
// supervisor's death must stay visible to the caller.
//
// closed(externalStop) alone is not a sound discriminator for that external
// stop, though: a systemd stop SIGTERMs the whole control group at once, so
// agy can be reaped before the signal goroutine has forwarded the signal, or
// while the select in run can still choose done over the now-ready external
// channel. externalStop then never closes, and the raw wait status reports a
// SIGTERM death that resolveExitCode would write as ExitSIGTERM, misreporting
// the infrastructure stop as a cancel (the F-08 race; MEASURED 2026-12-03 in
// the opposite interleaving, covered by
// TestSupervisorExternalTermLeavesSentinelAbsent). The cancel sentinel file is
// the ground truth, because the manager writes it BEFORE its signal: for a
// SIGTERM signal death with neither the timeout nor the cancel flag closed
// (both close before the supervisor's own Terminate, so an unflagged SIGTERM
// death can only come from outside), an absent file means the SIGTERM was
// external, and the sentinel is left unwritten so the restore path reports
// interrupted exactly as on the channel-observed path. A present file means a
// manager cancel the supervisor missed observing in time, and the sentinel is
// still written (cancelled).
func writeTerminalSentinel(jobDir string, code int, waitFailed, signalTerm bool, externalStop, timedOut, cancelled <-chan struct{}) error {
	if closed(externalStop) {
		return nil
	}
	if signalTerm && !closed(timedOut) && !closed(cancelled) {
		// An unflagged SIGTERM death can only be an external termination or a
		// manager cancel whose observation lost the race; the cancel sentinel
		// file on disk is the ground truth (the manager writes it before its
		// signal). Present: write the sentinel (cancelled). Absent: the signal
		// came from outside, so leave the sentinel unwritten and let the
		// restore path report interrupted, exactly as on the channel-observed
		// path.
		_, statErr := os.Stat(jobstore.CancelPath(jobDir))
		cancelFilePresent := statErr == nil
		if !cancelFilePresent {
			return nil
		}
	}
	return jobstore.WriteExitCodeDir(jobDir, resolveExitCode(code, waitFailed, closed(timedOut), closed(cancelled)))
}
