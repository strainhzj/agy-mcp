package policy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// writeManifestBody writes one manifest body for the loader tests. POSIX
// writes it 0440 because LoadProjectManifest refuses a group- or
// world-writable one; Windows cannot express those bits, so it writes the
// ordinary 0666 and relies on the loader skipping the POSIX-only check (the
// same trade writeManifest in internal/config makes).
func writeManifestBody(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "project-manifest.json")
	mode := os.FileMode(0o440)
	if runtime.GOOS == "windows" {
		mode = 0o666
	}
	if err := os.WriteFile(path, []byte(body), mode); err != nil {
		t.Fatalf("write manifest: %v", err)
	}
	return path
}

// validManifestBody returns the canonical launcher output with the snapshot
// root pointed at a fresh absolute temp dir. The dir is marshaled through
// json and ToSlash'd because the root is an OS path: on Windows it carries
// backslashes that are invalid JSON escapes, and IsAbs needs the drive.
func validManifestBody(t *testing.T) string {
	t.Helper()
	root, err := json.Marshal(filepath.ToSlash(t.TempDir()))
	if err != nil {
		t.Fatalf("marshal snapshot root: %v", err)
	}
	return strings.Replace(validManifestBodyTemplate(), `"/srv/snapshots/proj-1"`, string(root), 1)
}

// validManifestBodyTemplate is the canonical body with the POSIX placeholder
// root; see validManifestBody for the platform-correct variant.
func validManifestBodyTemplate() string {
	return `{"schema_version":1,` +
		`"project_id":"proj-1",` +
		`"snapshot_root":"/srv/snapshots/proj-1",` +
		`"snapshot_fingerprint":"sha256:` + strings.Repeat("a", 64) + `",` +
		`"worker_mount":"/workspace",` +
		`"read_only":true}`
}

// TestLoadProjectManifestRejectsUnknownField pins the strict-decode contract:
// a typo'd or foreign field name must refuse the manifest instead of loading
// as if it were the intended one (encoding/json silently drops unknown keys,
// so the plain Unmarshal the loader runs after the field checks would never
// notice). Removing the unknown-field loop in LoadProjectManifest turns this
// red.
func TestLoadProjectManifestRejectsUnknownField(t *testing.T) {
	body := strings.Replace(validManifestBody(t),
		`"read_only":true`, `"read_only":true,"snapshot_root_override":"/tmp/evil"`, 1)
	_, err := LoadProjectManifest(writeManifestBody(t, body))
	if err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("want an unknown-field refusal, got %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal([]byte(body), &decoded); err != nil {
		t.Fatalf("test body invalid JSON: %v", err)
	}
}

// TestLoadProjectManifestAcceptsExactSchema is the control: the canonical
// launcher output loads without error.
func TestLoadProjectManifestAcceptsExactSchema(t *testing.T) {
	if _, err := LoadProjectManifest(writeManifestBody(t, validManifestBody(t))); err != nil {
		t.Fatalf("valid manifest refused: %v", err)
	}
}

// TestLoadProjectManifestRejectsDuplicateField pins the duplicate-key half of
// decodeStrictObject: last-key-wins would let a redefined field hide the
// operator's real value.
func TestLoadProjectManifestRejectsDuplicateField(t *testing.T) {
	body := strings.Replace(validManifestBody(t),
		`"worker_mount":"/workspace"`, `"worker_mount":"/workspace","worker_mount":"/other"`, 1)
	_, err := LoadProjectManifest(writeManifestBody(t, body))
	if err == nil || !strings.Contains(err.Error(), "duplicate field") {
		t.Fatalf("want a duplicate-field refusal, got %v", err)
	}
}
