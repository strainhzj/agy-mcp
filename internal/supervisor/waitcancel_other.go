//go:build !linux && !windows && !darwin

package supervisor

// waitForCancel is never reached on unsupported platforms: Run refuses via
// proc.Supported before the cancel wait. It returns channels that never fire so
// the package compiles; the second channel exists for the POSIX external-
// termination path and is meaningless here.
func waitForCancel(_ string) (cancel <-chan struct{}, external <-chan struct{}, stop func()) {
	return make(chan struct{}), make(chan struct{}), func() {}
}
