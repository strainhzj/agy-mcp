//go:build linux || darwin

package gitproof

import "syscall"

const (
	openDirectory = syscall.O_DIRECTORY
	openNoFollow  = syscall.O_NOFOLLOW
)
