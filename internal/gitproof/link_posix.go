//go:build linux || darwin

package gitproof

import "syscall"

func linkCount(info any) uint64 {
	if st, ok := info.(*syscall.Stat_t); ok {
		return uint64(st.Nlink)
	}
	return 2 // unknown shape: conservative for live admission
}
