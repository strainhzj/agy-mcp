package policy

import (
	"strings"
	"testing"
)

// v2ManifestBody assembles a v2 manifest with the given kind, ceiling and
// epoch, on the canonical v1 skeleton. An epoch of "" omits the field (only
// valid for snapshot).
func v2ManifestBody(kind, ceiling, epoch string) string {
	var b strings.Builder
	b.WriteString(`{"schema_version":2,`)
	b.WriteString(`"project_id":"proj-1",`)
	b.WriteString(`"snapshot_root":"/srv/snapshots/proj-1",`)
	b.WriteString(`"snapshot_fingerprint":"sha256:` + strings.Repeat("a", 64) + `",`)
	b.WriteString(`"worker_mount":"/workspace",`)
	b.WriteString(`"read_only":true,`)
	b.WriteString(`"workspace_kind":"` + kind + `",`)
	b.WriteString(`"access_ceiling":"` + ceiling + `"`)
	if epoch != "" {
		b.WriteString(`,"workspace_epoch":"` + epoch + `"`)
	}
	b.WriteString(`}`)
	return b.String()
}

// epochB is a second fingerprint-shaped value distinct from the skeleton's
// fingerprint (all "a"s).
var epochB = "sha256:" + strings.Repeat("b", 64)

// TestLoadProjectManifestV1NormalizesToSnapshot pins the v1 bridge: a v1
// manifest must load as the snapshot kind with a read-only ceiling and the
// fingerprint as its epoch, so every caller after the loader sees one shape.
// Removing normalizeV1 turns this red.
func TestLoadProjectManifestV1NormalizesToSnapshot(t *testing.T) {
	m, err := LoadProjectManifest(writeManifestBody(t, validManifestBody(t)))
	if err != nil {
		t.Fatalf("v1 manifest refused: %v", err)
	}
	if m.WorkspaceKind != WorkspaceKindSnapshot {
		t.Fatalf("v1 kind = %q, want snapshot", m.WorkspaceKind)
	}
	if m.AccessCeiling != AccessReadOnly {
		t.Fatalf("v1 ceiling = %q, want read-only", m.AccessCeiling)
	}
	if m.WorkspaceEpoch != m.SnapshotFingerprint {
		t.Fatalf("v1 epoch = %q, want the snapshot fingerprint", m.WorkspaceEpoch)
	}
}

// TestLoadProjectManifestV2SnapshotExplicitEpochOptional is the v2 control:
// a snapshot instance spells kind and ceiling, and may omit the epoch
// because the fingerprint already names the generation.
func TestLoadProjectManifestV2SnapshotExplicitEpochOptional(t *testing.T) {
	m, err := LoadProjectManifest(writeManifestBody(t, v2ManifestBody("snapshot", "read-only", "")))
	if err != nil {
		t.Fatalf("v2 snapshot manifest refused: %v", err)
	}
	if m.WorkspaceKind != WorkspaceKindSnapshot || m.AccessCeiling != AccessReadOnly {
		t.Fatalf("decoded kind/ceiling = %q/%q", m.WorkspaceKind, m.AccessCeiling)
	}
	if m.WorkspaceEpoch != m.SnapshotFingerprint {
		t.Fatalf("snapshot epoch = %q, want the fingerprint", m.WorkspaceEpoch)
	}
}

// TestLoadProjectManifestV2CopyRequiresEpoch pins the writable-generation
// rule: a copy instance without a workspace_epoch would make two
// generations indistinguishable, so the loader must refuse it.
func TestLoadProjectManifestV2CopyRequiresEpoch(t *testing.T) {
	_, err := LoadProjectManifest(writeManifestBody(t, v2ManifestBody("copy", "workspace-write", "")))
	if err == nil || !strings.Contains(err.Error(), "missing the required field") {
		t.Fatalf("copy without epoch: want a missing-field refusal, got %v", err)
	}
}

// TestLoadProjectManifestV2CopyAcceptsGenerationEpoch is the copy control:
// kind, ceiling and a distinct epoch load cleanly.
func TestLoadProjectManifestV2CopyAcceptsGenerationEpoch(t *testing.T) {
	m, err := LoadProjectManifest(writeManifestBody(t, v2ManifestBody("copy", "workspace-write", epochB)))
	if err != nil {
		t.Fatalf("copy manifest refused: %v", err)
	}
	if m.WorkspaceKind != WorkspaceKindCopy || m.AccessCeiling != AccessWorkspaceWrite {
		t.Fatalf("decoded kind/ceiling = %q/%q", m.WorkspaceKind, m.AccessCeiling)
	}
	if m.WorkspaceEpoch != epochB {
		t.Fatalf("epoch = %q, want %q", m.WorkspaceEpoch, epochB)
	}
}

// TestLoadProjectManifestV2SnapshotRejectsWriteCeiling pins the snapshot
// invariant (design section 4.1): a snapshot instance is always read-only,
// so a write ceiling on the snapshot kind is a deployment error the loader
// refuses rather than a runtime risk.
func TestLoadProjectManifestV2SnapshotRejectsWriteCeiling(t *testing.T) {
	_, err := LoadProjectManifest(writeManifestBody(t, v2ManifestBody("snapshot", "workspace-write", "")))
	if err == nil || !strings.Contains(err.Error(), "always read-only") {
		t.Fatalf("snapshot with write ceiling: want refusal, got %v", err)
	}
}

// TestLoadProjectManifestV2RejectsEpochEqualToFingerprintForCopy pins the
// generation-distinctness rule the validate function enforces for copy and
// live: reusing the fingerprint would let two generations share one epoch.
// Removing that check in validate turns this red.
func TestLoadProjectManifestV2RejectsEpochEqualToFingerprintForCopy(t *testing.T) {
	_, err := LoadProjectManifest(writeManifestBody(t, v2ManifestBody("copy", "workspace-write", "sha256:"+strings.Repeat("a", 64))))
	if err == nil || !strings.Contains(err.Error(), "generation value") {
		t.Fatalf("copy epoch equal to fingerprint: want refusal, got %v", err)
	}
}

// TestLoadProjectManifestV2RejectsUnknownKindAndCeiling pins the closed
// spellings on the new fields: an unknown workspace_kind or access_ceiling
// must refuse the manifest at load time.
func TestLoadProjectManifestV2RejectsUnknownKindAndCeiling(t *testing.T) {
	if _, err := LoadProjectManifest(writeManifestBody(t, v2ManifestBody("banana", "read-only", ""))); err == nil || !strings.Contains(err.Error(), "workspace_kind") {
		t.Fatalf("unknown kind: want refusal naming the field, got %v", err)
	}
	if _, err := LoadProjectManifest(writeManifestBody(t, v2ManifestBody("copy", "write", epochB))); err == nil || !strings.Contains(err.Error(), "access_ceiling") {
		t.Fatalf("unknown ceiling: want refusal naming the field, got %v", err)
	}
}

// TestLoadProjectManifestV2RejectsBadEpochShape pins the epoch encoding: it
// shares the fingerprint pattern, so a bare hex or another algorithm tag is
// refused rather than accepted as an opaque string.
func TestLoadProjectManifestV2RejectsBadEpochShape(t *testing.T) {
	for _, bad := range []string{strings.Repeat("c", 64), "sha3:" + strings.Repeat("c", 64)} {
		_, err := LoadProjectManifest(writeManifestBody(t, v2ManifestBody("copy", "workspace-write", bad)))
		if err == nil || !strings.Contains(err.Error(), "workspace_epoch") {
			t.Fatalf("epoch %q: want a shape refusal naming the field, got %v", bad, err)
		}
	}
}

// TestLoadProjectManifestV2RejectsV1WithV2Fields pins the v1 field set: a
// v1 manifest carrying a v2 field refuses as an unknown field, because the
// version chose the v1 schema before any other check (normalizeV1 carries a
// matching guard for direct callers). Removing the version-aware knownNames
// selection turns this red.
func TestLoadProjectManifestV2RejectsV1WithV2Fields(t *testing.T) {
	body := strings.Replace(validManifestBody(t),
		`"read_only":true`, `"read_only":true,"workspace_kind":"copy"`, 1)
	_, err := LoadProjectManifest(writeManifestBody(t, body))
	if err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("v1 manifest with v2 fields: want an unknown-field refusal, got %v", err)
	}
}

// TestLoadProjectManifestV2RejectsV1UnknownFieldStill pins that the v2 build
// keeps the v1 strictness: the canonical v1 body with a foreign field must
// still refuse under the v1 field set.
func TestLoadProjectManifestV2RejectsV1UnknownFieldStill(t *testing.T) {
	body := strings.Replace(validManifestBody(t),
		`"read_only":true`, `"read_only":true,"mounts":[]`, 1)
	_, err := LoadProjectManifest(writeManifestBody(t, body))
	if err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("v1 manifest with mounts: want refusal, got %v", err)
	}
}
