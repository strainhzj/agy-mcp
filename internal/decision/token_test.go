package decision

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// readTokenFile guards the credential boundary: a wrong file (a note, a
// config, a binary) must fail loudly here rather than as a baffling 401 at
// the service. Removing the length or charset check in readTokenFile turns
// the matching case red.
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
	if _, err := readTokenFile(write("short", "too-short")); err == nil || !strings.Contains(err.Error(), "32..4096") {
		t.Errorf("short token: err = %v, want a length refusal", err)
	}
	if _, err := readTokenFile(write("binary", string([]byte{0x00, 0x01})+strings.Repeat("a", 40))); err == nil || !strings.Contains(err.Error(), "non-printable") {
		t.Errorf("binary token: err = %v, want a charset refusal", err)
	}
	if _, err := readTokenFile(filepath.Join(dir, "absent")); err == nil {
		t.Error("missing file: err = nil, want a read failure")
	}
}
