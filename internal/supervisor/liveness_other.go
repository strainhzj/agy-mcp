//go:build !linux && !darwin && !windows

package supervisor

func selfBootID() string                       { return "" }
func selfStartTimeTicks() (uint64, bool)       { return 0, false }
