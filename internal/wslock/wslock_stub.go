//go:build !linux && !darwin

package wslock

// The flock primitives have no portable non-blocking form here, and the
// writable pipeline refuses to run without them: every admission on such a
// platform fails closed (see ErrUnsupported). The registry helpers are also
// stubbed so callers keep one shape; the CI suite exercises the package's
// logic on Linux and macOS, which is where the profile actually deploys.

import "errors"

var errStub = errors.New("workspace locks are unsupported on this platform")

func AdmissionMutex(stateDir string) (func(), error) { return nil, errStub }

func TryLock(stateDir string, mode Mode) (func(), error) { return nil, errStub }

func WriteHolder(stateDir string, h Holder) error { return errStub }

func RemoveHolder(stateDir, jobID string) error { return errStub }

func LoadHolders(stateDir string) ([]Holder, error) { return nil, errStub }

func loadHolder(stateDir, jobID string) (Holder, error) { return Holder{}, errStub }
