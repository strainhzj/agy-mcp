// Package policy: the project manifest a protected (pi profile) deployment
// loads at startup, and the strict decoding it demands.
//
// The manifest is the deployment-side statement of what this instance serves:
// which project, which snapshot version, and where that snapshot lives on the
// host. It is produced by the controlled pipeline (deploy/launch-pi.sh writes
// it next to the instance's control-plane state) and read by the control plane
// only; the worker never sees it, and no tool parameter can supply any of its
// values. internal/config owns the environment mapping and the checks that
// need the state directory; this file owns the file format and the field
// rules, so the two cannot drift on what a manifest means.
package policy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
)

// ManifestSchemaVersion is the v1 project-manifest contract version this
// build understands, and ManifestSchemaVersionV2 is the writable-instance
// extension (design plans/write-capability-design.md section 4.1). A manifest
// carrying any other value is refused rather than guessed at, because a
// newer manifest may carry rules this build does not implement. The two
// versions share one shape: v2 adds three fields (workspace_kind,
// access_ceiling, workspace_epoch) and normalizes a v1 manifest to the
// snapshot kind with a read-only ceiling, so callers after LoadProjectManifest
// see one structure regardless of the on-disk version.
const (
	ManifestSchemaVersion   = 1
	ManifestSchemaVersionV2 = 2
)

// WorkspaceKind names the served-tree form a v2 manifest delivers. snapshot
// is the read-only staged copy the v1 contract serves; copy is the isolated
// writable copy a job round writes into (the W1 default for write instances);
// live is the real project directory behind the section 4.0 trust boundary
// (delivered with W2: the launcher performs the full source checks and the
// server relies on them plus its own startup gate).
type WorkspaceKind string

const (
	WorkspaceKindSnapshot WorkspaceKind = "snapshot"
	WorkspaceKindCopy     WorkspaceKind = "copy"
	WorkspaceKindLive     WorkspaceKind = "live"
)

// MountIDPattern bounds a mount id to characters the launcher can bake into
// generated scripts and mount paths without quoting surprises.
var MountIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,31}$`)

// Mount is one extra directory the deployment grants the worker beyond the
// main workspace (design section 4.1). The worker-view path is derived, never
// configured: it is always /mounts/<id>.
type Mount struct {
	// ID is the deployment-assigned mount name.
	ID string `json:"id"`
	// HostPath is the absolute host directory backing the mount.
	HostPath string `json:"host_path"`
	// ReadOnly forces a read-only bind regardless of the job access level.
	ReadOnly bool `json:"read_only"`
	// MinAccess is the lowest access level that sees this mount at all.
	MinAccess AccessLevel `json:"min_access"`
}

// WorkerPath returns the fixed worker-view mount point for this mount.
func (m Mount) WorkerPath() string { return "/mounts/" + m.ID }

// Validate checks one mount entry. Every failure names the mount so a
// multi-mount manifest is debuggable from the error alone.
func (m Mount) Validate() error {
	if !MountIDPattern.MatchString(m.ID) {
		return fmt.Errorf("mount %q: id must match %s", m.ID, MountIDPattern)
	}
	if !filepath.IsAbs(m.HostPath) {
		return fmt.Errorf("mount %q: host_path %q must be absolute", m.ID, m.HostPath)
	}
	if strings.ContainsAny(m.HostPath, "\x00\r\n") {
		return fmt.Errorf("mount %q: host_path contains control characters", m.ID)
	}
	switch m.MinAccess {
	case AccessReadOnly, AccessWorkspaceWrite, AccessOps:
	default:
		return fmt.Errorf("mount %q: min_access %q must be one of read-only, workspace-write, ops", m.ID, string(m.MinAccess))
	}
	if m.ReadOnly && m.MinAccess != AccessReadOnly {
		return fmt.Errorf("mount %q: read_only with min_access %q is contradictory; a read-only mount admits read-only jobs", m.ID, string(m.MinAccess))
	}
	return nil

}

// WorkerMountPath is the neutral, worker-view mount point a protected
// instance serves its project snapshot at. It is fixed by the profile, not
// configurable: the control plane runs in the host view (where no such mount
// exists) and maps between the two, so a caller-visible path never names a
// host path.
const WorkerMountPath = "/workspace"

// FingerprintPrefix is the only accepted snapshot-fingerprint encoding: a
// lowercase SHA-256 digest with an explicit algorithm tag, so a future
// algorithm change is a contract change rather than an ambiguous longer hex
// string.
const FingerprintPrefix = "sha256:"

// ManifestFields are the required top-level fields, in the order the manifest
// writer emits them. It exists so the unknown-field check and the
// required-field check read from one list.
var manifestFields = []string{
	"schema_version", "project_id", "snapshot_root",
	"snapshot_fingerprint", "worker_mount", "read_only",
}

// manifestFieldsV2 extends the v1 set with the writable-instance fields. A
// v2 manifest must carry workspace_kind and access_ceiling; workspace_epoch
// is required only for copy and live (the snapshot epoch is the snapshot
// fingerprint, so the field would repeat it), plus the optional mounts array
// (W2). A build without mount support refuses the field as unknown, so an
// older server never serves a newer manifest shape.
var manifestFieldsV2 = append(append([]string{}, manifestFields...),
	"workspace_kind", "access_ceiling", "workspace_epoch", "mounts")

// projectIDPattern bounds a project id to characters the launcher can bake
// into generated scripts and JSON without quoting surprises. It is the same
// shape the launcher enforces on PI_PROJECT_ID.
var projectIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// fingerprintPattern is the snapshot fingerprint shape: "sha256:" plus 64
// lowercase hex characters.
var fingerprintPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// ProjectManifest is the decoded, validated project manifest. Every field is
// deployment-assigned: nothing here comes from a tool call, and a protected
// instance refuses to start without a manifest that satisfies all of these
// rules.
type ProjectManifest struct {
	// SchemaVersion must be ManifestSchemaVersion or ManifestSchemaVersionV2.
	SchemaVersion int `json:"schema_version"`
	// ProjectID is the deployment-assigned project identity.
	ProjectID string `json:"project_id"`
	// SnapshotRoot is the host-side absolute path of the tree this instance
	// serves (the staged snapshot for v1, the workspace copy for v2 copy).
	// It is the host side of the WorkerMount mapping.
	SnapshotRoot string `json:"snapshot_root"`
	// SnapshotFingerprint binds the instance to one snapshot version
	// ("sha256:<64 hex>").
	SnapshotFingerprint string `json:"snapshot_fingerprint"`
	// WorkerMount must be WorkerMountPath.
	WorkerMount string `json:"worker_mount"`
	// ReadOnly must be true: a protected instance serves a read-only snapshot.
	ReadOnly bool `json:"read_only"`
	// WorkspaceKind is the v2 served-tree form. A v1 manifest normalizes to
	// WorkspaceKindSnapshot. Note on the design example: plans section 4.1
	// sketches a separate workspace_root spelling for the worker view; this
	// build keeps one host-path field (snapshot_root) and leaves the
	// /workspace-host worker mapping to the launcher-generated wrapper, so
	// the manifest carries no field a second writer could let drift.
	WorkspaceKind WorkspaceKind `json:"workspace_kind"`
	// AccessCeiling is the deployment's maximum grantable access level. A
	// snapshot instance is always read-only; copy and live may carry any of
	// the three levels.
	AccessCeiling AccessLevel `json:"access_ceiling"`
	// Mounts are the optional extra directories (W2). Empty is the normal
	// shape; entries must be unique by id and host path and must not overlap
	// the main workspace or each other.
	Mounts []Mount `json:"mounts,omitempty"`
	// WorkspaceEpoch identifies one writable generation ("sha256:<64 hex>").
	// For snapshot it is the snapshot fingerprint; for copy and live the
	// launcher derives it from project, kind, directory, ceiling and a nonce
	// persisted next to the manifest, and this field must be present.
	WorkspaceEpoch string `json:"workspace_epoch"`
}

// LoadProjectManifest reads and validates the manifest at path. Every failure
// is fail-closed: the caller must treat an error as a startup failure, never
// as a reason to continue with a partially understood manifest.
//
// The checks are the file-format half of the startup gate. The checks that
// need the state directory (the manifest must not live inside it, and the
// snapshot root must not overlap it) live in internal/config, which owns the
// state directory.
func LoadProjectManifest(path string) (ProjectManifest, error) {
	if path == "" {
		return ProjectManifest{}, fmt.Errorf("project manifest path is empty")
	}
	if !filepath.IsAbs(path) {
		return ProjectManifest{}, fmt.Errorf("project manifest path %q is not absolute", path)
	}
	info, err := os.Stat(path)
	if err != nil {
		return ProjectManifest{}, fmt.Errorf("read project manifest %s: %w", path, err)
	}
	if info.IsDir() {
		return ProjectManifest{}, fmt.Errorf("project manifest %s is a directory", path)
	}
	// The manifest is deployment-owned configuration. A group- or world-writable
	// one could be rewritten by anything the worker can reach, so refuse it
	// rather than trusting a file another process may edit. The rule is
	// POSIX-only: on Windows Go derives FileMode from the read-only attribute
	// alone, so group bits never exist there and the check cannot say anything
	// meaningful (the profile's real deployment is POSIX-only; Windows exists
	// so the package compiles and its logic tests run).
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o022 != 0 {
		return ProjectManifest{}, fmt.Errorf("project manifest %s is group- or world-writable (%s); the deployment must write it 0440 or tighter", path, info.Mode().Perm())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return ProjectManifest{}, fmt.Errorf("read project manifest %s: %w", path, err)
	}
	fields, err := decodeStrictObject(data)
	if err != nil {
		return ProjectManifest{}, fmt.Errorf("project manifest %s is not a strict JSON object: %w", path, err)
	}
	// The schema version chooses the field set before any other check: a v2
	// manifest must not fail on its own new fields, and a v1 manifest must
	// not gain v2 expectations. A missing or non-numeric version is refused
	// here rather than left to the decode below, whose error would name the
	// type instead of the contract.
	version, err := manifestSchemaVersion(fields)
	if err != nil {
		return ProjectManifest{}, fmt.Errorf("project manifest %s: %w", path, err)
	}
	knownNames := manifestFields
	if version == ManifestSchemaVersionV2 {
		knownNames = manifestFieldsV2
	}
	known := make(map[string]bool, len(knownNames))
	required := make(map[string]bool, len(knownNames))
	for _, name := range knownNames {
		known[name] = true
		required[name] = true
	}
	// mounts is optional at every version: absence is the normal shape, and
	// presence is validated as a whole array after decode.
	delete(required, "mounts")
	if version == ManifestSchemaVersion {
		delete(required, "workspace_kind")
		delete(required, "access_ceiling")
		delete(required, "workspace_epoch")
	} else if k, kerr := jsonStringField(fields, "workspace_kind"); kerr != nil || (k != "copy" && k != "live") {
		// The epoch requirement applies only to the writable kinds, and only
		// once the kind spelling itself is known: an unknown kind must name
		// the kind error, not a missing-epoch error.
		delete(required, "workspace_epoch")
	}
	for name := range required {
		if _, ok := fields[name]; !ok {
			return ProjectManifest{}, fmt.Errorf("project manifest %s is missing the required field %q", path, name)
		}
	}
	// decodeStrictObject cannot know the schema, so unknown-field rejection
	// lives here: a typo'd field name would otherwise load as if it were the
	// intended one (encoding/json silently drops unknown keys), defeating the
	// deployment-owned file the startup gate is meant to verify.
	for name := range fields {
		if !known[name] {
			return ProjectManifest{}, fmt.Errorf("project manifest %s has unknown field %q; the schema allows only: %s", path, name, strings.Join(knownNames, ", "))
		}
	}
	var m ProjectManifest
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return ProjectManifest{}, fmt.Errorf("project manifest %s: %w", path, err)
	}
	if version == ManifestSchemaVersion {
		if err := m.normalizeV1(); err != nil {
			return ProjectManifest{}, fmt.Errorf("project manifest %s: %w", path, err)
		}
	}
	if version == ManifestSchemaVersionV2 && m.WorkspaceKind == WorkspaceKindSnapshot && m.WorkspaceEpoch == "" {
		// The snapshot epoch is the fingerprint (design section 4.1): the
		// field may be omitted on a v2 snapshot manifest and defaults here,
		// so callers after the loader always see a filled epoch.
		m.WorkspaceEpoch = m.SnapshotFingerprint
	}
	if err := m.validate(version); err != nil {
		return ProjectManifest{}, fmt.Errorf("project manifest %s: %w", path, err)
	}
	if err := m.validateMounts(); err != nil {
		return ProjectManifest{}, fmt.Errorf("project manifest %s: %w", path, err)
	}
	return m, nil
}

// validateMounts enforces the W2 mounts contract (design section 4.1): every
// entry self-validates, ids and host paths are unique, and no mount overlaps
// the main workspace or another mount. Path identity is judged on the
// canonical host path so a bind-style alias cannot smuggle a second view of
// the same tree past the overlap rules.
func (m *ProjectManifest) validateMounts() error {
	if len(m.Mounts) == 0 {
		return nil
	}
	if len(m.Mounts) > 16 {
		return fmt.Errorf("declares %d mounts; the contract allows at most 16", len(m.Mounts))
	}
	root, err := m.SnapshotRootCanonical()
	if err != nil {
		return err
	}
	seenID := map[string]bool{}
	seenPath := map[string]string{}
	canonical := make([]string, len(m.Mounts))
	for i, mount := range m.Mounts {
		if err := mount.Validate(); err != nil {
			return err
		}
		if seenID[mount.ID] {
			return fmt.Errorf("mount id %q is defined more than once", mount.ID)
		}
		seenID[mount.ID] = true
		resolved, err := filepath.Abs(mount.HostPath)
		if err != nil {
			return fmt.Errorf("mount %q: resolve host_path: %w", mount.ID, err)
		}
		if resolved == root || withinDir(root, resolved) || withinDir(resolved, root) {
			return fmt.Errorf("mount %q host_path %s overlaps the main workspace %s", mount.ID, resolved, root)
		}
		if other, clash := seenPath[resolved]; clash {
			return fmt.Errorf("mount id %q and mount id %q share host_path %s", mount.ID, other, resolved)
		}
		seenPath[resolved] = mount.ID
		canonical[i] = resolved
	}
	for i, mount := range m.Mounts {
		for j := i + 1; j < len(m.Mounts); j++ {
			if withinDir(canonical[i], canonical[j]) || withinDir(canonical[j], canonical[i]) {
				return fmt.Errorf("mount %q and mount %q host paths nest; a mount must not contain another", mount.ID, m.Mounts[j].ID)
			}
		}
	}
	return nil
}

// manifestSchemaVersion reads the schema_version field ahead of the full
// decode: it must be a JSON number matching one of the understood contract
// versions, because the version decides which field set the rest of the
// loader applies.
func manifestSchemaVersion(fields map[string]json.RawMessage) (int, error) {
	raw, ok := fields["schema_version"]
	if !ok {
		return 0, fmt.Errorf("is missing the required field %q", "schema_version")
	}
	var version int
	if err := json.Unmarshal(raw, &version); err != nil {
		return 0, fmt.Errorf("has schema_version %s; want the number %d or %d", string(raw), ManifestSchemaVersion, ManifestSchemaVersionV2)
	}
	if version != ManifestSchemaVersion && version != ManifestSchemaVersionV2 {
		return 0, fmt.Errorf("has schema_version %d; this build understands version %d or %d", version, ManifestSchemaVersion, ManifestSchemaVersionV2)
	}
	return version, nil
}

// normalizeV1 fills the v2 fields for a v1 manifest: the snapshot kind, a
// read-only ceiling, and the fingerprint as the epoch. After this the v2
// validation runs on one shape, so v1 and v2 manifests cannot drift on what
// the shared fields mean.
func (m *ProjectManifest) normalizeV1() error {
	if m.WorkspaceKind != "" || m.AccessCeiling != "" || m.WorkspaceEpoch != "" {
		return fmt.Errorf("has schema_version %d but carries v2 fields", ManifestSchemaVersion)
	}
	m.WorkspaceKind = WorkspaceKindSnapshot
	m.AccessCeiling = AccessReadOnly
	m.WorkspaceEpoch = m.SnapshotFingerprint
	return nil
}

// jsonStringField decodes one known-present raw field as a JSON string. It
// exists for the pre-decode checks that need a field's value before the
// full decode runs.
func jsonStringField(fields map[string]json.RawMessage, name string) (string, error) {
	var s string
	if err := json.Unmarshal(fields[name], &s); err != nil {
		return "", err
	}
	return s, nil
}

// validate enforces the shared and per-version field rules after decode and
// normalization. It is fail-closed: any mismatch is a startup error, never a
// fallback to a default. The v1 epoch is the fingerprint by construction
// (normalizeV1), so the copy/live epoch rules only bite on v2 manifests.
func (m ProjectManifest) validate(version int) error {
	if !projectIDPattern.MatchString(m.ProjectID) {
		return fmt.Errorf("has project_id %q; want 1-64 characters of lowercase letters, digits, dot, dash or underscore, starting with a letter or digit", m.ProjectID)
	}
	if !filepath.IsAbs(m.SnapshotRoot) {
		return fmt.Errorf("has snapshot_root %q; want an absolute host path", m.SnapshotRoot)
	}
	if !fingerprintPattern.MatchString(m.SnapshotFingerprint) {
		return fmt.Errorf("has snapshot_fingerprint %q; want %s followed by 64 lowercase hex characters", m.SnapshotFingerprint, FingerprintPrefix)
	}
	if m.WorkerMount != WorkerMountPath {
		return fmt.Errorf("has worker_mount %q; the protected profile fixes it at %s", m.WorkerMount, WorkerMountPath)
	}
	if !m.ReadOnly {
		return fmt.Errorf("has read_only %v; a protected instance serves a read-only snapshot, so it must be true", m.ReadOnly)
	}
	switch m.WorkspaceKind {
	case WorkspaceKindSnapshot, WorkspaceKindCopy, WorkspaceKindLive:
	default:
		return fmt.Errorf("has workspace_kind %q; want one of: %s", string(m.WorkspaceKind), strings.Join([]string{string(WorkspaceKindSnapshot), string(WorkspaceKindCopy), string(WorkspaceKindLive)}, ", "))
	}
	if _, err := ParseAccessLevel(string(m.AccessCeiling)); err != nil {
		return fmt.Errorf("has access_ceiling %q; %v", string(m.AccessCeiling), err)
	}
	if m.WorkspaceKind == WorkspaceKindSnapshot && m.AccessCeiling != AccessReadOnly {
		return fmt.Errorf("has workspace_kind %q with access_ceiling %q; a snapshot instance is always read-only", string(m.WorkspaceKind), string(m.AccessCeiling))
	}
	if !fingerprintPattern.MatchString(m.WorkspaceEpoch) {
		return fmt.Errorf("has workspace_epoch %q; want %s followed by 64 lowercase hex characters", m.WorkspaceEpoch, FingerprintPrefix)
	}
	if version == ManifestSchemaVersionV2 && m.WorkspaceKind != WorkspaceKindSnapshot && m.WorkspaceEpoch == m.SnapshotFingerprint {
		// The epoch is the launcher's generation stamp for a writable tree;
		// reusing the snapshot fingerprint would collapse two generations
		// into one. Snapshot instances legitimately share it.
		return fmt.Errorf("has workspace_epoch equal to snapshot_fingerprint for a %s instance; the launcher must derive a generation value", string(m.WorkspaceKind))
	}
	return nil
}

// withinDir reports whether path is dir itself or lies underneath it. Both
// arguments must be absolute clean paths; the mount checks canonicalize
// before calling.
func withinDir(dir, path string) bool {
	rel, err := filepath.Rel(dir, path)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, "../")
}

// decodeStrictObject decodes a JSON object into its raw fields, rejecting
// duplicate keys. Unknown-field rejection needs the schema and lives in
// LoadProjectManifest; encoding/json alone can do neither: it silently
// drops unknown fields and keeps the last of a duplicated key, so a
// manifest with a typo'd field name or a redefined field would load as if
// it were the intended one.
func decodeStrictObject(data []byte) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return nil, fmt.Errorf("want a JSON object")
	}
	fields := map[string]json.RawMessage{}
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, fmt.Errorf("object keys must be strings")
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, fmt.Errorf("field %q: %w", key, err)
		}
		if _, dup := fields[key]; dup {
			return nil, fmt.Errorf("duplicate field %q", key)
		}
		fields[key] = raw
	}
	if _, err := dec.Token(); err != nil { // the closing brace
		return nil, err
	}
	if dec.More() {
		return nil, fmt.Errorf("unexpected data after the JSON object")
	}
	return fields, nil
}

// SnapshotRootCanonical canonicalizes the manifest's snapshot root for the
// policy: EvalSymlinks first (see resolveExistingDir), then Abs, and it must
// exist and be a directory. It is separate from LoadProjectManifest so the
// caller controls when the filesystem is consulted, and so the error names
// the manifest field rather than the file.
func (m ProjectManifest) SnapshotRootCanonical() (string, error) {
	if !filepath.IsAbs(m.SnapshotRoot) {
		return "", fmt.Errorf("snapshot_root %q is not absolute", m.SnapshotRoot)
	}
	return resolveExistingDir(m.SnapshotRoot)
}
