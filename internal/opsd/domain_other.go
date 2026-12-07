//go:build !linux

package opsd

import "fmt"

func CgroupDomainEmpty(root string) (bool, error) {
	return false, fmt.Errorf("cgroup domain checks are Linux-only")
}
