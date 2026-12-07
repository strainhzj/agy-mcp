package gitproof

import (
	"bytes"
	"crypto/sha1"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type testEntry struct {
	mode uint32
	path string
	ext  uint16
}

// makeIndex builds a real v2 index body, including entry padding and its
// trailing SHA-1. It is deliberately constructed here rather than copied
// from a fixture so each test can target one field.
func makeIndex(entries []testEntry, extensions ...[]byte) []byte {
	var body bytes.Buffer
	body.WriteString("DIRC")
	binary.Write(&body, binary.BigEndian, uint32(2))
	binary.Write(&body, binary.BigEndian, uint32(len(entries)))
	for i, e := range entries {
		start := body.Len()
		fixed := make([]byte, 62)
		binary.BigEndian.PutUint32(fixed[24:28], e.mode)
		for j := 0; j < 20; j++ {
			fixed[40+j] = byte(i + 1)
		}
		flags := uint16(len(e.path))
		if e.ext != 0 {
			flags |= flagExtended
		}
		binary.BigEndian.PutUint16(fixed[60:62], flags)
		body.Write(fixed)
		if e.ext != 0 {
			binary.Write(&body, binary.BigEndian, e.ext)
		}
		body.WriteString(e.path)
		body.WriteByte(0)
		if pad := (8 - (body.Len()-start)%8) % 8; pad != 0 {
			body.Write(make([]byte, pad))
		}
	}
	for _, ext := range extensions {
		body.Write(ext[:4])
		binary.Write(&body, binary.BigEndian, uint32(len(ext)-8))
		body.Write(ext[8:])
	}
	sum := sha1.Sum(body.Bytes())
	return append(body.Bytes(), sum[:]...)
}

func TestParseIndexRoundTrip(t *testing.T) {
	b := makeIndex([]testEntry{{0o100644, "a.txt", 0}, {0o100755, "dir/b.sh", 0}, {0o120000, "link", 0}})
	entries, err := ParseIndex(b)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 3 || entries[0].Path != "a.txt" || entries[1].Mode != "100755" || entries[2].Mode != "120000" {
		t.Fatalf("entries drifted: %+v", entries)
	}
	if entries[0].OID != "0101010101010101010101010101010101010101" {
		t.Fatalf("OID = %q", entries[0].OID)
	}
}

func TestValidateIndexRejectsCorruptionAndUnsupportedEntries(t *testing.T) {
	tests := map[string]func([]byte) []byte{
		"bad checksum":          func(b []byte) []byte { b[len(b)-1] ^= 1; return b },
		"future version":        func(b []byte) []byte { binary.BigEndian.PutUint32(b[4:8], 4); return b },
		"truncated":             func(b []byte) []byte { return b[:len(b)-10] },
		"intent to add":         func(b []byte) []byte { return makeIndex([]testEntry{{0o100644, "a", extIntentToAdd}}) },
		"unknown extended flag": func(b []byte) []byte { return makeIndex([]testEntry{{0o100644, "a", 0x8000}}) },
		"conflict stage": func(b []byte) []byte {
			b = makeIndex([]testEntry{{0o100644, "a", 0}})
			binary.BigEndian.PutUint16(b[12+60:12+62], 0x3000)
			return b
		},
		"unsupported mode": func(b []byte) []byte { return makeIndex([]testEntry{{0o100600, "a", 0}}) },
		"unsorted":         func(b []byte) []byte { return makeIndex([]testEntry{{0o100644, "b", 0}, {0o100644, "a", 0}}) },
		"nested git":       func(b []byte) []byte { return makeIndex([]testEntry{{0o100644, "sub/.git/config", 0}}) },
		"unnormalized":     func(b []byte) []byte { return makeIndex([]testEntry{{0o100644, "../a", 0}}) },
		"link extension": func(b []byte) []byte {
			ext := []byte("LINK")
			return makeIndex(nil, append(ext, 0, 0, 0, 0))
		},
		"sparse directory extension": func(b []byte) []byte {
			ext := []byte("SDIR")
			return makeIndex(nil, append(ext, 0, 0, 0, 0))
		},
		"unknown extension": func(b []byte) []byte {
			ext := []byte("NOPE")
			return makeIndex(nil, append(ext, 0, 0, 0, 0))
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			b := makeIndex([]testEntry{{0o100644, "a", 0}})
			if _, err := ParseIndex(mutate(b)); err == nil {
				t.Fatalf("accepted %s", name)
			}
		})
	}
}

func TestParseIndexAllowsIgnorableOptionalExtensions(t *testing.T) {
	ext := append([]byte("TREE"), 0, 0, 0, 0)
	if _, err := ParseIndex(makeIndex([]testEntry{{0o100644, "a", 0}}, ext)); err != nil {
		t.Fatalf("TREE extension refused: %v", err)
	}
}

func TestValidateIndexFileShape(t *testing.T) {
	dir := t.TempDir()
	if _, err := ValidateIndex(dir); err == nil {
		t.Fatal("directory accepted as an index")
	}
	path := filepath.Join(dir, "index")
	if err := os.WriteFile(path, []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateIndex(path); err == nil || !strings.Contains(err.Error(), "truncated") {
		t.Fatalf("short index = %v", err)
	}
}
