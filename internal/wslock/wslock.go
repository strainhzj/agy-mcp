// Package wslock is the workspace lock machinery of a protected writable
// instance (design plans/write-capability-design.md section 4.4-2): the
// admission mutex, the workspace lock a job's supervisor holds for the job's
// whole lifetime, and the holder registry the next admission sweeps when it
// finds crash residue.
//
// The layout lives in one instance's state directory: ws-adm is the
// admission mutex (held only while an admission decision is being made, so
// two managers serialize their decisions but nothing holds it across a
// spawn), ws-lock is the workspace lock itself (LOCK_SH per read-only job,
// LOCK_EX for a write or ops job, always non-blocking: contention is a
// refusal, never a wait), and ws-holders/ carries one JSON row per live
// acquisition. The supervisor - not the manager - holds the workspace lock,
// so a manager crash cannot drop a running job's claim (W0-6b).
//
// flock is the only primitive here: every acquisition is non-blocking, and
// the kernel releases all of a dead process's locks, which is what makes the
// registry sweep meaningful (a live supervisor's right is guaranteed by the
// kernel lock; the row only records who to ask).
package wslock

import (
	"errors"
	"path/filepath"
)

// File and directory names inside the state directory. They are contract:
// the launcher, the manager, the supervisor and the doctor all derive the
// same paths from these constants.
const (
	// AdmissionFile is the admission-mutex lock file.
	AdmissionFile = "ws-adm"
	// LockFile is the workspace lock file the supervisors hold.
	LockFile = "ws-lock"
	// HoldersDirName is the holder-registry directory under the state dir.
	HoldersDirName = "ws-holders"
)

// Mode is the lock mode a job holds. Shared is the read-only tier (any
// number of holders may hold it together), exclusive is the write and ops
// tiers (one holder, and it excludes every shared holder).
type Mode string

const (
	ModeShared    Mode = "shared"
	ModeExclusive Mode = "exclusive"
)

// ErrBusy is the non-blocking contention result: the lock is held. Callers
// surface it as a refusal (and the manager marks the synthetic job), never
// as a wait.
var ErrBusy = errors.New("workspace lock is held by another job")

// ErrUnsupported is returned by every primitive on platforms without the
// flock build file. The writable pipeline refuses admissions there rather
// than running without the exclusion it depends on.
var ErrUnsupported = errors.New("workspace locks are unsupported on this platform")

// WorkerState is the worker lifecycle a holder row records, so a sweep can
// tell "the worker was already released" from "the worker may still be
// running" without a cgroup read.
type WorkerState string

const (
	// WorkerArmed: the supervisor spawned but has not released the worker
	// past its handshake barrier yet.
	WorkerArmed WorkerState = "armed"
	// WorkerRunning: the worker passed the barrier and is executing.
	WorkerRunning WorkerState = "running"
	// WorkerNone: the job failed before a worker existed (spawn failure).
	WorkerNone WorkerState = "none"
)

// Holder is one live acquisition row (design section 4.4-2). The file name
// is the job id; the fields pin the supervisor's identity for the sweep
// (pid, start-time ticks, boot id - the same triple the job store uses for
// liveness) and the cgroup the supervisor delegated for final-population
// checks.
type Holder struct {
	// JobID is the job that holds the lock (also the row's file name).
	JobID string `json:"job_id"`
	// Mode is shared or exclusive.
	Mode Mode `json:"mode"`
	// SupervisorPID, SupervisorTicks and BootID pin the supervisor process
	// the same way the job store pins a supervisor: all three must match for
	// the sweep to believe the process is the recorded supervisor.
	SupervisorPID   int    `json:"supervisor_pid"`
	SupervisorTicks uint64 `json:"supervisor_ticks"`
	BootID          string `json:"boot_id"`
	// CgroupPath is the supervisor's delegated cgroup (W1 wiring); empty
	// until that lands, in which case the sweep treats population as
	// unverifiable.
	CgroupPath string `json:"cgroup_path,omitempty"`
	// WorkerState is armed, running or none (see the WorkerState constants).
	WorkerState WorkerState `json:"worker_state"`
}

// HolderPath is the registry row path for one job.
func HolderPath(stateDir, jobID string) string {
	return filepath.Join(stateDir, HoldersDirName, jobID+".json")
}

// ErrNoHolder reports a missing registry row.
var ErrNoHolder = errors.New("no holder row")

// LoadHolder reads one acquisition row. ErrNoHolder when absent.
func LoadHolder(stateDir, jobID string) (Holder, error) {
	h, err := loadHolder(stateDir, jobID)
	if err != nil {
		return Holder{}, err
	}
	if h.JobID == "" {
		return Holder{}, ErrNoHolder
	}
	return h, nil
}

// holdersDir is the registry directory for a state dir.
func holdersDir(stateDir string) string {
	return filepath.Join(stateDir, HoldersDirName)
}

// holderJSON is the on-disk encoding of one row; it exists so the JSON names
// are pinned in one place.
type holderJSON struct {
	JobID           string `json:"job_id"`
	Mode            string `json:"mode"`
	SupervisorPID   int    `json:"supervisor_pid"`
	SupervisorTicks uint64 `json:"supervisor_ticks"`
	BootID          string `json:"boot_id"`
	CgroupPath      string `json:"cgroup_path,omitempty"`
	WorkerState     string `json:"worker_state"`
}

func holderToJSON(h Holder) holderJSON {
	return holderJSON{
		JobID: h.JobID, Mode: string(h.Mode),
		SupervisorPID: h.SupervisorPID, SupervisorTicks: h.SupervisorTicks,
		BootID: h.BootID, CgroupPath: h.CgroupPath,
		WorkerState: string(h.WorkerState),
	}
}

func holderFromJSON(j holderJSON) Holder {
	return Holder{
		JobID: j.JobID, Mode: Mode(j.Mode),
		SupervisorPID: j.SupervisorPID, SupervisorTicks: j.SupervisorTicks,
		BootID: j.BootID, CgroupPath: j.CgroupPath,
		WorkerState: WorkerState(j.WorkerState),
	}
}
