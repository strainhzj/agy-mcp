//go:build !linux && !darwin

package gitproof

// Hard-link identity is platform-specific. Writable deployment is refused
// outside the flock platforms, so an unknown shape is treated as linked and
// live exports fail closed.
func linkCount(info any) uint64 { return 2 }
