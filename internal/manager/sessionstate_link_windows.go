//go:build windows

package manager

import "fmt"

// linkSessionOutSlot is unsupported on Windows: the protected launcher and
// its bwrap channel contract are POSIX-only. Refuse explicitly rather than
// relying on Windows symlink privileges being present in CI or a service.
func linkSessionOutSlot(link, target string) error {
	return fmt.Errorf("session channels require the POSIX protected launcher")
}
