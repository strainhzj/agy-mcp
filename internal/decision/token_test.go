package decision

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// readTokenFile guards the credential boundary: a wrong file (a note, a
// config, a binary) must fail loudly here rather than as a baffling 401 at
// the service. Removing the length or charset check in readTokenFile turns
// the matching case red. The returned error is classified: its message names
// the failure class without the path, and Unwrap keeps the path for the
// server's own logs.
func TestReadTokenFile(t *testing.T) {
	valid := strings.Repeat("aB3-xY9_", 5) // 40 printable ASCII bytes
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if got, err := readTokenFile(write("valid", valid+"\n")); err != nil || got != valid {
		t.Errorf("valid token: got %q, %v", got, err)
	}
	_, err := readTokenFile(write("short", "too-short"))
	cls, ok := errors.AsType[*Error](err)
	if !ok || cls.Kind != KindToken {
		t.Fatalf("short token: err = %v, want a KindToken error", err)
	}
	if strings.Contains(cls.Error(), dir) {
		t.Errorf("sanitized message leaked the path: %v", cls)
	}
	if !strings.Contains(cls.Unwrap().Error(), "32..4096") {
		t.Errorf("detail = %v, want the length refusal", cls.Unwrap())
	}
	_, err = readTokenFile(write("binary", string([]byte{0x00, 0x01})+strings.Repeat("a", 40)))
	cls, ok = errors.AsType[*Error](err)
	if !ok || cls.Kind != KindToken {
		t.Fatalf("binary token: err = %v, want a KindToken error", err)
	}
	if !strings.Contains(cls.Unwrap().Error(), "non-printable") {
		t.Errorf("detail = %v, want the charset refusal", cls.Unwrap())
	}
	_, err = readTokenFile(filepath.Join(dir, "absent"))
	cls, ok = errors.AsType[*Error](err)
	if !ok || cls.Kind != KindToken {
		t.Fatalf("missing file: err = %v, want a KindToken error", err)
	}
	_, err = readTokenFile(write("oversize", strings.Repeat("a", tokenMaxRead+1)))
	cls, ok = errors.AsType[*Error](err)
	if !ok || cls.Kind != KindToken {
		t.Fatalf("oversize file: err = %v, want a KindToken error", err)
	}
}
