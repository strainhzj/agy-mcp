//go:build !linux

package supervisor

import "errors"

// The delegated-cgroup helpers are Linux-only (the clone3 spawn refuses
// elsewhere); stubs keep the call sites compiling.

func selfCgroupPath() (string, error) { return "", errCgroupStub }

func jobCgroupPath(jobID string) string { return "" }

var errCgroupStub = errors.New("delegated cgroups are Linux-only")
