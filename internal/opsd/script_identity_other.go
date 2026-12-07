//go:build !linux && !darwin

package opsd

import "os"

func scriptFileIdentity(info os.FileInfo) (uint64, uint64) {
	// Windows and other targets do not expose a portable inode through the Go
	// FileInfo contract. Content, size and mode remain mandatory; the zero
	// identity makes a platform-specific implementation visible to callers.
	return 0, 0
}
