//go:build darwin

package opsd

import (
	"fmt"
	"syscall"
)

func applyScriptDomain() error {
	return fmt.Errorf("NoNewPrivs and the five capability sets are not available on this platform")
}

func execScriptTarget(path string, argv []string) error {
	return syscall.Exec(path, argv, []string{"PATH=/usr/bin:/bin", "HOME=/", "LANG=C", "LC_ALL=C"})
}
