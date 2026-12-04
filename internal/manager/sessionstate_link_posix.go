//go:build !windows

package manager

import "os"

// linkSessionOutSlot creates the fixed outbox slot. Protected deployments run
// the POSIX launcher, where an ordinary symlink is sufficient; bwrap follows
// it inside the outer namespace.
func linkSessionOutSlot(link, target string) error { return os.Symlink(target, link) }
