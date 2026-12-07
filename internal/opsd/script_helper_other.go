//go:build !linux && !darwin

package opsd

import "fmt"

func applyScriptDomain() error {
	return fmt.Errorf("script execution domain is not supported on this platform")
}

func execScriptTarget(string, []string) error {
	return fmt.Errorf("script execution domain is not supported on this platform")
}
