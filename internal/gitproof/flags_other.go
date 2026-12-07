//go:build !linux && !darwin

package gitproof

// The writable pipeline is refused outside POSIX; these keep the package
// buildable while os.Root still supplies traversal containment.
const (
	openDirectory = 0
	openNoFollow  = 0
)
