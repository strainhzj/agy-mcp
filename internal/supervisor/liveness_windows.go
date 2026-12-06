//go:build windows

package supervisor

// The holder registry's identity primitives have no Windows form yet: the
// writable pipeline refuses admissions on platforms without the lock
// machinery (internal/wslock), so these stubs only keep the build whole.
// Keep the semantics in sync with internal/manager/liveness_windows.go when
// the Windows holder path is implemented.

func selfBootID() string { return "windows" }

func selfStartTimeTicks() (uint64, bool) { return 0, false }
