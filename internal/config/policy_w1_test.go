package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/tphakala/agy-mcp/v2/internal/jobstore"
	"github.com/tphakala/agy-mcp/v2/internal/policy"
)

// v2 fingerprint and epoch values: the epoch must differ from the
// fingerprint for a writable kind (the loader refuses equality).
var (
	w1Fingerprint = "sha256:" + strings.Repeat("a", 64)
	w1Epoch       = "sha256:" + strings.Repeat("b", 64)
)

// writeManifestV2 writes a v2 project manifest with the given kind and
// ceiling; the epoch field is included only for writable kinds, matching the
// loader's requirement.
func writeManifestV2(t *testing.T, snapshot, project, fingerprint, kind, ceiling, epoch string) string {
	t.Helper()
	path := filepath.Join(dir(t), "project-manifest.json")
	root, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatalf("marshal snapshot root: %v", err)
	}
	body := `{"schema_version":2,"project_id":"` + project +
		`","snapshot_root":` + string(root) +
		`,"snapshot_fingerprint":"` + fingerprint +
		`","worker_mount":"/workspace","read_only":true` +
		`,"workspace_kind":"` + kind + `","access_ceiling":"` + ceiling + `"`
	if epoch != "" {
		body += `,"workspace_epoch":"` + epoch + `"`
	}
	body += `}`
	perm := os.FileMode(0o440)
	if runtime.GOOS == "windows" {
		perm = 0o666
	}
	if err := os.WriteFile(path, []byte(body), perm); err != nil {
		t.Fatalf("write manifest: %v", err)
	}
	return path
}

// writeV2Record writes a contract-2 deployment record carrying the
// writable-instance fields, the way a v2 launcher would.
func writeV2Record(t *testing.T, stateDir, project, instance, fingerprint, kind, ceiling, epoch string) {
	t.Helper()
	if err := jobstore.WriteInstanceRecord(stateDir, jobstore.InstanceRecord{
		Contract:            jobstore.InstanceContractV2,
		ProjectID:           project,
		InstanceID:          instance,
		SnapshotFingerprint: fingerprint,
		WorkspaceKind:       kind,
		AccessCeiling:       ceiling,
		WorkspaceEpoch:      epoch,
	}); err != nil {
		t.Fatalf("write instance record: %v", err)
	}
}

// writeACLFile stages a caller table the way the launcher would, 0440 on
// POSIX (the loader refuses a group- or world-writable table).
func writeACLFile(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(dir(t), "client-acl.json")
	perm := os.FileMode(0o440)
	if runtime.GOOS == "windows" {
		perm = 0o666
	}
	if err := os.WriteFile(path, []byte(body), perm); err != nil {
		t.Fatalf("write acl: %v", err)
	}
	return path
}

var w1ACLBody = `{"schema_version":1,"callers":[{"caller_id":"pi-main","token_sha256":"` +
	strings.Repeat("1", 64) + `","max_access":"workspace-write"},{"caller_id":"audit","token_sha256":"` +
	strings.Repeat("2", 64) + `","max_access":"read-only","read_all":true}]}`

// w1EnvV2 builds the environment for a copy-instance resolve: a v2 manifest
// (copy, workspace-write ceiling, distinct epoch), a matching contract-2
// record, the ACL table and the min-free threshold. Subtests unset the piece
// they are testing.
func w1EnvV2(t *testing.T) map[string]string {
	t.Helper()
	env := piEnv(t)
	snapshot := dir(t)
	state := env[EnvStateDir]
	manifest := writeManifestV2(t, snapshot, "proj-1", w1Fingerprint, "copy", "workspace-write", w1Epoch)
	writeV2Record(t, state, "proj-1", "inst-1", w1Fingerprint, "copy", "workspace-write", w1Epoch)
	env[EnvProjectManifest] = manifest
	env[EnvSnapshotFingerprint] = w1Fingerprint
	env[EnvClientACL] = writeACLFile(t, w1ACLBody)
	env[EnvWorkspaceMinFree] = "1073741824"
	env[EnvGitBin] = "/usr/bin/git"
	env[EnvOpsIssuedFile] = filepath.Join(dir(t), "ops-issued")
	if err := os.WriteFile(env[EnvOpsIssuedFile], []byte("false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return env
}

// TestResolveW1bParameterRelaxation pins the two independent W1b opt-ins at
// the configuration boundary. A writable copy may open either control alone
// or both, while the v1 snapshot rejects both opt-outs.
func TestResolveW1bParameterRelaxation(t *testing.T) {
	t.Run("inline schema only", func(t *testing.T) {
		env := w1EnvV2(t)
		env[EnvInlineJSONSchemaOnly] = "true"
		c, err := resolveFor(t, env)
		if err != nil {
			t.Fatalf("resolve: %v", err)
		}
		if !c.Policy.WritableParametersAllowed() || c.Policy.DisableJSONSchema {
			t.Fatalf("inline-only policy = %+v, want writable schema enabled", c.Policy)
		}
		if c.Policy.Mode.DisableClientMode == false {
			t.Fatal("inline-only opt-in changed client mode")
		}
	})

	t.Run("client mode only", func(t *testing.T) {
		env := w1EnvV2(t)
		env[EnvDisableMode] = "false"
		env[EnvAllowedModes] = "accept-edits,review"
		c, err := resolveFor(t, env)
		if err != nil {
			t.Fatalf("resolve: %v", err)
		}
		if c.Policy.Mode.DisableClientMode || len(c.Policy.Mode.ClientAllowedModes) != 2 {
			t.Fatalf("mode-only policy = %+v, want client mode with two whitelist values", c.Policy.Mode)
		}
		if err := c.Policy.Mode.CheckClientMode("review"); err != nil {
			t.Fatalf("client whitelist refused request mode: %v", err)
		}
		if !c.Policy.DisableJSONSchema {
			t.Fatal("mode-only opt-in changed json_schema")
		}
	})

	t.Run("client whitelist does not authorize fixed mode", func(t *testing.T) {
		env := w1EnvV2(t)
		env[EnvDisableMode] = "false"
		env[EnvAllowedModes] = "client-only"
		env[EnvFixedMode] = "client-only"
		if _, err := resolveFor(t, env); err == nil || !strings.Contains(err.Error(), "fixed mode") {
			t.Fatalf("client whitelist authorized unmeasured fixed mode: %v", err)
		}
	})

	t.Run("both independent opt-ins", func(t *testing.T) {
		env := w1EnvV2(t)
		env[EnvInlineJSONSchemaOnly] = "true"
		env[EnvDisableMode] = "false"
		env[EnvAllowedModes] = "accept-edits"
		c, err := resolveFor(t, env)
		if err != nil {
			t.Fatalf("resolve: %v", err)
		}
		if c.Policy.DisableJSONSchema || c.Policy.Mode.DisableClientMode {
			t.Fatalf("combined policy = %+v, want both controls open", c.Policy)
		}
	})

	t.Run("mode opt-in requires whitelist", func(t *testing.T) {
		env := w1EnvV2(t)
		env[EnvDisableMode] = "false"
		if _, err := resolveFor(t, env); err == nil || !strings.Contains(err.Error(), EnvAllowedModes) {
			t.Fatalf("missing mode whitelist = %v, want an %s refusal", err, EnvAllowedModes)
		}
	})

	t.Run("snapshot rejects both opt-outs", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			set  map[string]string
		}{
			{"inline schema", map[string]string{EnvInlineJSONSchemaOnly: "true"}},
			{"client mode", map[string]string{EnvDisableMode: "false", EnvAllowedModes: "accept-edits"}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				env := piEnv(t)
				for name, value := range tc.set {
					env[name] = value
				}
				if _, err := resolveFor(t, env); err == nil {
					t.Fatal("snapshot accepted a W1b opt-out")
				}
			})
		}
	})
}

// TestResolveWriteInstanceRequiresACL pins the design rule (section 4.2-2):
// a ceiling above read-only cannot resolve callers without the ACL table, so
// the start is refused; the same environment with a valid table resolves and
// the policy carries the table; and a broken table is a startup error rather
// than a silent downgrade.
func TestResolveWriteInstanceRequiresACL(t *testing.T) {
	t.Run("missing acl refused", func(t *testing.T) {
		env := w1EnvV2(t)
		delete(env, EnvClientACL)
		if _, err := resolveFor(t, env); err == nil || !strings.Contains(err.Error(), EnvClientACL) {
			t.Fatalf("write instance without ACL = %v, want an %s refusal", err, EnvClientACL)
		}
	})
	t.Run("valid acl loads", func(t *testing.T) {
		env := w1EnvV2(t)
		c, err := resolveFor(t, env)
		if err != nil {
			t.Fatalf("resolve with ACL: %v", err)
		}
		if c.Policy.ClientACL == nil {
			t.Fatalf("policy carries no ACL")
		}
		row, ok := c.Policy.ClientACL.TokenCaller(strings.Repeat("1", 64))
		if !ok || row.CallerID != "pi-main" || row.MaxAccess != policy.AccessWorkspaceWrite {
			t.Fatalf("token lookup = %+v ok=%v, want pi-main workspace-write", row, ok)
		}
		if c.Policy.WorkspaceKind != policy.WorkspaceKindCopy || c.Policy.AccessCeiling != policy.AccessWorkspaceWrite {
			t.Fatalf("kind/ceiling = %q/%q", c.Policy.WorkspaceKind, c.Policy.AccessCeiling)
		}
		if c.Policy.WorkspaceEpoch != w1Epoch {
			t.Fatalf("epoch = %q, want %q", c.Policy.WorkspaceEpoch, w1Epoch)
		}
	})
	t.Run("broken acl refused", func(t *testing.T) {
		env := w1EnvV2(t)
		env[EnvClientACL] = writeACLFile(t, `{"schema_version":1,"callers":[]}`)
		if _, err := resolveFor(t, env); err == nil || !strings.Contains(err.Error(), "no caller rows") {
			t.Fatalf("empty ACL = %v, want a no-caller-rows refusal", err)
		}
	})
	t.Run("read-only instance keeps optional acl", func(t *testing.T) {
		// The v1 control: no ACL env, read-only ceiling resolves with a nil
		// table (v1 deployments keep their single-token shape).
		env := piEnv(t)
		c, err := resolveFor(t, env)
		if err != nil {
			t.Fatalf("v1 resolve: %v", err)
		}
		if c.Policy.ClientACL != nil {
			t.Fatalf("read-only instance loaded an ACL it was never given")
		}
		if c.Policy.WorkspaceKind != policy.WorkspaceKindSnapshot || c.Policy.AccessCeiling != policy.AccessReadOnly {
			t.Fatalf("v1 kind/ceiling = %q/%q", c.Policy.WorkspaceKind, c.Policy.AccessCeiling)
		}
	})
}

// TestResolveWriteInstanceRequiresMinFree pins the flood-gate precondition
// (design sections 4.3 and 4.4-6): a writable instance without a threshold
// refuses the start (fail-closed), a read-only instance with the knob set is
// a configuration error, and a writable instance with the knob resolves to
// the parsed byte count.
func TestResolveWriteInstanceRequiresMinFree(t *testing.T) {
	t.Run("missing min-free refused", func(t *testing.T) {
		env := w1EnvV2(t)
		delete(env, EnvWorkspaceMinFree)
		if _, err := resolveFor(t, env); err == nil || !strings.Contains(err.Error(), EnvWorkspaceMinFree) {
			t.Fatalf("write instance without min-free = %v, want an %s refusal", err, EnvWorkspaceMinFree)
		}
	})
	t.Run("read-only instance with knob refused", func(t *testing.T) {
		env := piEnv(t)
		env[EnvWorkspaceMinFree] = "1024"
		if _, err := resolveFor(t, env); err == nil || !strings.Contains(err.Error(), "no access above read-only") {
			t.Fatalf("read-only with min-free = %v, want a set-but-unneeded refusal", err)
		}
	})
	t.Run("min-free parses", func(t *testing.T) {
		env := w1EnvV2(t)
		c, err := resolveFor(t, env)
		if err != nil {
			t.Fatalf("resolve: %v", err)
		}
		if c.Policy.WorkspaceMinFreeBytes != int64(1073741824) {
			t.Fatalf("min-free = %d, want 1073741824", c.Policy.WorkspaceMinFreeBytes)
		}
	})
}

// TestResolveDeploymentRecordV2 pins the record/manifest tie for writable
// instances: a v1 record under a v2 manifest is a half-upgraded deployment,
// a contract-2 record disagreeing with the manifest names the mismatch, and
// an agreeing pair resolves.
func TestResolveDeploymentRecordV2(t *testing.T) {
	t.Run("v1 record under v2 manifest refused", func(t *testing.T) {
		env := w1EnvV2(t)
		writeRecordFingerprint(t, env[EnvStateDir], "proj-1", "inst-1", w1Fingerprint)
		if _, err := resolveFor(t, env); err == nil || !strings.Contains(err.Error(), "writable-instance fields") {
			t.Fatalf("v1 record under v2 manifest = %v, want a contract refusal", err)
		}
	})
	t.Run("mismatched epoch refused", func(t *testing.T) {
		env := w1EnvV2(t)
		writeV2Record(t, env[EnvStateDir], "proj-1", "inst-1", w1Fingerprint, "copy", "workspace-write", "sha256:"+strings.Repeat("c", 64))
		if _, err := resolveFor(t, env); err == nil || !strings.Contains(err.Error(), "same writable generation") {
			t.Fatalf("mismatched epoch = %v, want a generation refusal", err)
		}
	})
	t.Run("unknown future contract refused", func(t *testing.T) {
		env := w1EnvV2(t)
		if err := jobstore.WriteInstanceRecord(env[EnvStateDir], jobstore.InstanceRecord{
			Contract:            jobstore.InstanceContractV2 + 1,
			ProjectID:           "proj-1",
			InstanceID:          "inst-1",
			SnapshotFingerprint: w1Fingerprint,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := resolveFor(t, env); err == nil || !strings.Contains(err.Error(), "contract") {
			t.Fatalf("future contract = %v, want a contract refusal", err)
		}
	})
}

// TestResolveWriteInstanceRequiresGitBinary pins the trusted capture
// prerequisite: a writable instance must name an absolute control-plane Git
// binary, while a v1 read-only instance does not need one.
func TestResolveWriteInstanceRequiresGitBinary(t *testing.T) {
	env := w1EnvV2(t)
	delete(env, EnvGitBin)
	if _, err := resolveFor(t, env); err == nil || !strings.Contains(err.Error(), EnvGitBin) {
		t.Fatalf("write instance without Git binary = %v, want refusal", err)
	}
	env = w1EnvV2(t)
	env[EnvGitBin] = "relative/git"
	if _, err := resolveFor(t, env); err == nil || !strings.Contains(err.Error(), "absolute") {
		t.Fatalf("relative Git binary = %v, want refusal", err)
	}
}
