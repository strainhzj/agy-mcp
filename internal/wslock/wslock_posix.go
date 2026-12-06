//go:build linux || darwin

package wslock

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// AdmissionMutex takes the admission mutex (ws-adm, LOCK_EX non-blocking) and
// returns the release func. It serializes admission decisions: two managers
// (or a manager racing a launcher) take turns deciding, but nothing holds the
// mutex across a spawn. The caller must release it as soon as the decision is
// recorded, and it is a runtime error to release twice.
func AdmissionMutex(stateDir string) (func(), error) {
	f, err := os.OpenFile(filepath.Join(stateDir, AdmissionFile), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open admission mutex: %w", err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("%w: admission mutex: %v", ErrBusy, err)
	}
	released := false
	return func() {
		if released {
			return
		}
		released = true
		syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		f.Close()
	}, nil
}

// TryLock takes the workspace lock (ws-lock) non-blocking: shared for the
// read-only tier, exclusive for write and ops. The caller keeps the returned
// release func for the job's whole lifetime - in production the supervisor
// holds it, which is why the release func is safe to carry across process
// lifetimes only in the supervisor's hands.
func TryLock(stateDir string, mode Mode) (func(), error) {
	flag := syscall.LOCK_SH
	if mode == ModeExclusive {
		flag = syscall.LOCK_EX
	}
	f, err := os.OpenFile(filepath.Join(stateDir, LockFile), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open workspace lock: %w", err)
	}
	if err := syscall.Flock(int(f.Fd()), flag|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("%w: %s: %v", ErrBusy, mode, err)
	}
	released := false
	return func() {
		if released {
			return
		}
		released = true
		syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		f.Close()
	}, nil
}

// WriteHolder records one live acquisition row (atomic and durable, like the
// job store's writes: a torn row would read as residue the sweep cannot
// classify).
func WriteHolder(stateDir string, h Holder) error {
	if err := os.MkdirAll(holdersDir(stateDir), 0o700); err != nil {
		return fmt.Errorf("create holder registry: %w", err)
	}
	b, err := json.Marshal(holderToJSON(h))
	if err != nil {
		return err
	}
	path := HolderPath(stateDir, h.JobID)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return fmt.Errorf("write holder row: %w", err)
	}
	// The rename is the atomic publish; fsync the file and its directory so a
	// crash cannot leave a row half-written or unlinked from its directory.
	if f, ferr := os.Open(tmp); ferr == nil {
		f.Sync()
		f.Close()
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("publish holder row: %w", err)
	}
	if d, derr := os.Open(holdersDir(stateDir)); derr == nil {
		d.Sync()
		d.Close()
	}
	return nil
}

// RemoveHolder drops one acquisition row. Removing an absent row is not an
// error (the sweep and the release path can race a crash cleanup).
func RemoveHolder(stateDir, jobID string) error {
	err := os.Remove(HolderPath(stateDir, jobID))
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove holder row %s: %w", jobID, err)
	}
	return nil
}

// LoadHolders returns every recorded acquisition row, sorted by job id so a
// sweep's decisions are deterministic across runs. A row that fails to decode
// is surfaced, not skipped: an unreadable row is exactly the residue the
// caller must refuse on.
func LoadHolders(stateDir string) ([]Holder, error) {
	entries, err := os.ReadDir(holdersDir(stateDir))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("read holder registry: %w", err)
	}
	var out []Holder
	for _, e := range entries {
		if e.IsDir() || !stringsHasSuffix(e.Name(), ".json") {
			continue
		}
		b, rerr := os.ReadFile(filepath.Join(holdersDir(stateDir), e.Name()))
		if rerr != nil {
			return nil, fmt.Errorf("read holder row %s: %w", e.Name(), rerr)
		}
		var j holderJSON
		if derr := json.Unmarshal(b, &j); derr != nil {
			return nil, fmt.Errorf("decode holder row %s: %w", e.Name(), derr)
		}
		out = append(out, holderFromJSON(j))
	}
	// insertion sort by JobID: rows number in the ones, no sort import needed
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j].JobID < out[j-1].JobID; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out, nil
}

func stringsHasSuffix(s, suffix string) bool {
	return len(s) >= len(suffix) && s[len(s)-len(suffix):] == suffix
}

// loadHolder decodes one row; an empty JobID means the row was absent.
func loadHolder(stateDir, jobID string) (Holder, error) {
	b, err := os.ReadFile(HolderPath(stateDir, jobID))
	if err != nil {
		if os.IsNotExist(err) {
			return Holder{}, nil
		}
		return Holder{}, fmt.Errorf("read holder row %s: %w", jobID, err)
	}
	var j holderJSON
	if err := json.Unmarshal(b, &j); err != nil {
		return Holder{}, fmt.Errorf("decode holder row %s: %w", jobID, err)
	}
	return holderFromJSON(j), nil
}
