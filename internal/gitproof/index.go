// Package gitproof validates and reads the native Git index without running
// Git against the source repository. The writable export pipeline uses it
// before any trusted Git command: an index accepted here has a supported
// version, a complete checksum, no intent-to-add entry, and no extension that
// would hide a second index representation from the entry walk.
//
// This package is deliberately a parser, not a Git implementation. Git still
// owns object encoding and tree construction; gitproof owns the admission
// decision and the flat entry list that entry reconstruction consumes.
package gitproof

import (
	"bytes"
	"crypto/sha1"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strings"
)

// MaxIndexBytes bounds the index read. An export from a larger repository is
// refused rather than allocating without a ceiling.
const MaxIndexBytes = 256 << 20

// Index magic and the only supported on-disk versions.
const (
	indexMagic = "DIRC"
	v2         = 2
	v3         = 3
)

// Index flags from Git's cache.h.
const (
	flagExtended = 0x4000
	flagValid    = 0x8000
)

// Extended flags from Git's cache.h.
const (
	extIntentToAdd  = 0x2000
	extSkipWorktree = 0x4000
)

// Supported optional extensions. TREE can be stale and is ignored because the
// export rebuilds trees from entries; UNTR also has an entry-file
// representation. The remaining optional extensions do not change the entry
// set. LINK (split index) and SDIR (sparse directory) are refused, as is any
// unknown extension: conservatism is the point of the gate.
var optionalExtensions = map[string]bool{
	"TREE": true,
	"UNTR": true,
	"REUC": true,
	"FSMN": true,
	"EOIE": true,
	"IEOT": true,
}

// Entry is one stage-zero index entry. Mode and OID are the exact values the
// subsequent ls-files/mktree pipeline must reproduce.
type Entry struct {
	Mode string
	OID  string
	Path string
}

// ValidateIndex reads path and returns its entries after checking every
// admission rule. It never writes path or its repository.
func ValidateIndex(path string) ([]Entry, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open index: %w", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat index: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("index is not a regular file")
	}
	if info.Size() > MaxIndexBytes {
		return nil, fmt.Errorf("index is %d bytes, over the %d byte limit", info.Size(), MaxIndexBytes)
	}
	b, err := io.ReadAll(io.LimitReader(f, MaxIndexBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read index: %w", err)
	}
	if len(b) > MaxIndexBytes {
		return nil, fmt.Errorf("index exceeds the %d byte limit", MaxIndexBytes)
	}
	return ParseIndex(b)
}

// ParseIndex validates an in-memory index and returns its entries.
func ParseIndex(b []byte) ([]Entry, error) {
	if len(b) < 32 {
		return nil, fmt.Errorf("index is truncated before the fixed header/checksum")
	}
	if string(b[:4]) != indexMagic {
		return nil, fmt.Errorf("index magic is %q, want DIRC", b[:4])
	}
	version := binary.BigEndian.Uint32(b[4:8])
	if version != v2 && version != v3 {
		return nil, fmt.Errorf("index version %d is unsupported; want 2 or 3", version)
	}
	bodyEnd := len(b) - sha1.Size
	if err := verifyChecksum(b[:bodyEnd], b[bodyEnd:]); err != nil {
		return nil, err
	}
	count := uint64(binary.BigEndian.Uint32(b[8:12]))
	// Every entry needs at least 62 fixed bytes plus its NUL. Check the count
	// against the body before iterating so a corrupt count cannot drive a long
	// loop whose first read immediately fails.
	if count > uint64(bodyEnd-12)/62 {
		return nil, fmt.Errorf("index entry count %d cannot fit in %d bytes", count, bodyEnd-12)
	}
	pos := 12
	entries := make([]Entry, 0, min(count, uint64(1<<20)))
	var previous string
	for i := uint64(0); i < count; i++ {
		entryStart := pos
		if pos+62 > bodyEnd {
			return nil, fmt.Errorf("index entry %d is truncated in its fixed fields", i)
		}
		flags := binary.BigEndian.Uint16(b[pos+60 : pos+62])
		if flags&0x3000 != 0 {
			return nil, fmt.Errorf("index entry %d has conflict stages; the export requires an unconflicted index", i)
		}
		extended := uint16(0)
		pos += 62
		if flags&flagExtended != 0 {
			if pos+2 > bodyEnd {
				return nil, fmt.Errorf("index entry %d is truncated in its extended flags", i)
			}
			extended = binary.BigEndian.Uint16(b[pos : pos+2])
			pos += 2
			if extended&extIntentToAdd != 0 {
				return nil, fmt.Errorf("index entry %d is intent-to-add; the export cannot omit its object", i)
			}
			const allowedExtended = extSkipWorktree
			if extended&^allowedExtended != 0 {
				return nil, fmt.Errorf("index entry %d has unsupported extended flags %#x", i, extended)
			}
		}
		nameStart := pos
		nul := bytes.IndexByte(b[pos:bodyEnd], 0)
		if nul < 0 {
			return nil, fmt.Errorf("index entry %d has an unterminated path", i)
		}
		pos += nul
		rawPath := b[nameStart:pos]
		if len(rawPath) == 0 {
			return nil, fmt.Errorf("index entry %d has an empty path; split-index (LINK) entries store their names elsewhere and are refused", i)
		}
		if err := validatePath(rawPath, i); err != nil {
			return nil, err
		}
		path := string(rawPath)
		if version == v2 && path <= previous {
			return nil, fmt.Errorf("index entry %d path %q is not strictly sorted", i, path)
		}
		previous = path
		pos++ // path NUL
		// v2/v3 pad the entry to a multiple of eight bytes from its start.
		if pad := (8 - (pos-entryStart)%8) % 8; pad != 0 {
			if pos+pad > bodyEnd {
				return nil, fmt.Errorf("index entry %d is truncated in padding", i)
			}
			for _, p := range b[pos : pos+pad] {
				if p != 0 {
					return nil, fmt.Errorf("index entry %d has non-zero padding", i)
				}
			}
			pos += pad
		}
		mode, err := indexMode(entryStart, b)
		if err != nil {
			return nil, fmt.Errorf("index entry %d: %w", i, err)
		}
		entries = append(entries, Entry{Mode: mode, OID: hex.EncodeToString(b[entryStart+40 : entryStart+60]), Path: path})
	}
	for pos < bodyEnd {
		if pos+8 > bodyEnd {
			return nil, fmt.Errorf("index extension header is truncated")
		}
		signature := string(b[pos : pos+4])
		size := uint64(binary.BigEndian.Uint32(b[pos+4 : pos+8]))
		pos += 8
		if size > uint64(bodyEnd-pos) {
			return nil, fmt.Errorf("index extension %s is truncated", signature)
		}
		if !optionalExtensions[signature] {
			return nil, fmt.Errorf("index extension %s is unsupported (split-index and sparse-directory forms are refused)", signature)
		}
		pos += int(size)
	}
	return entries, nil
}

func verifyChecksum(body, want []byte) error {
	sum := sha1.Sum(body)
	if !bytes.Equal(sum[:], want) {
		return fmt.Errorf("index checksum mismatch")
	}
	return nil
}

func validatePath(raw []byte, index uint64) error {
	if bytes.IndexByte(raw, '\\') >= 0 {
		return fmt.Errorf("index entry %d path contains a backslash", index)
	}
	for _, part := range strings.Split(string(raw), "/") {
		if part == "" || part == "." || part == ".." {
			return fmt.Errorf("index entry %d path is not normalized", index)
		}
		if part == ".git" {
			return fmt.Errorf("index entry %d enters a nested Git metadata path", index)
		}
	}
	return nil
}

// indexMode renders the entry's Git mode. Unknown mode bits are refused
// rather than passed to mktree, which would construct a tree Git cannot read.
func indexMode(entryStart int, b []byte) (string, error) {
	mode := binary.BigEndian.Uint32(b[entryStart+24 : entryStart+28])
	switch mode {
	case 0o100644:
		return "100644", nil
	case 0o100755:
		return "100755", nil
	case 0o120000:
		return "120000", nil
	case 0o160000:
		return "160000", nil
	default:
		return "", fmt.Errorf("unsupported mode %#o", mode)
	}
}
