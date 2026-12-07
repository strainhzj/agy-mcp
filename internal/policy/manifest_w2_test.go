package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeMountManifest writes a v2 manifest with the given mounts JSON and
// returns its path. The helper keeps the negative-control table readable.
func writeMountManifest(t *testing.T, dir, mountsJSON string) (string, string) {
	t.Helper()
	// Each case needs its own manifest file: a rewritten manifest cannot
	// share one 0440 file across subtests.
	dir = t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "srv"), 0o755); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(dir, "srv")
	manifest := `{"schema_version":2,"project_id":"p","snapshot_root":"` + dir + `/srv","snapshot_fingerprint":"sha256:` + string(fill('a', 64)) + `","worker_mount":"/workspace","read_only":true,"workspace_kind":"copy","access_ceiling":"workspace-write","workspace_epoch":"sha256:` + string(fill('b', 64)) + `"`
	if mountsJSON != "" {
		manifest += `,"mounts":` + mountsJSON
	}
	manifest += "}"
	path := filepath.Join(dir, "project-manifest.json")
	if err := os.WriteFile(path, []byte(manifest), 0o644); err != nil {
		t.Fatal(err)
	}
	return path, root
}

func fill(b byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return out
}

func TestMountManifestAcceptsWellFormedMounts(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "srv"), 0o755); err != nil {
		t.Fatal(err)
	}
	mounts := `[{"id":"docs","host_path":"` + filepath.Join(dir, "docs") + `","read_only":true,"min_access":"read-only"},{"id":"build","host_path":"` + filepath.Join(dir, "build") + `","read_only":false,"min_access":"workspace-write"}]`
	path, _ := writeMountManifest(t, dir, mounts)
	m, err := LoadProjectManifest(path)
	if err != nil {
		t.Fatalf("valid mounts refused: %v", err)
	}
	if len(m.Mounts) != 2 {
		t.Fatalf("mounts = %+v", m.Mounts)
	}
	if m.Mounts[0].WorkerPath() != "/mounts/docs" {
		t.Fatalf("worker path = %s", m.Mounts[0].WorkerPath())
	}
}

func TestMountManifestNegativeControls(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "srv"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, sub := range []string{"d", "e", "nest", filepath.Join("nest", "inner")} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	var manifestRoot string
	mk := func(mounts string) error {
		path, _ := writeMountManifest(t, dir, mounts)
		_, err := LoadProjectManifest(path)
		return err
	}
	mkWithRoot := func(mounts string, _ func(root string) string) error {
		// Write once to learn this manifest's root, then rewrite the same
		// manifest with NESTROOT spelled as that exact root. One file, one
		// mounts key, and the nesting target is the real snapshot root.
		path, root := writeMountManifest(t, dir, "[]")
		manifestRoot = root
		if _, err := LoadProjectManifest(path); err != nil {
			return err
		}
		manifest, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		updated := strings.ReplaceAll(string(manifest), "[]", strings.ReplaceAll(mounts, "NESTROOT", root+"/sub"))
		if err := os.WriteFile(path, []byte(updated), 0o644); err != nil {
			return err
		}
		_, err = LoadProjectManifest(path)
		return err
	}
	cases := []struct {
		name   string
		mounts string
		want   string
	}{
		{"uppercase id", `[{"id":"Docs","host_path":"/no/such","read_only":true,"min_access":"read-only"}]`, "id must match"},
		{"relative host path", `[{"id":"d","host_path":"rel","read_only":true,"min_access":"read-only"}]`, "must be absolute"},
		{"unknown min_access", `[{"id":"d","host_path":"/no/such","read_only":true,"min_access":"admin"}]`, "min_access"},
		{"contradictory read_only", `[{"id":"d","host_path":"/no/such","read_only":true,"min_access":"workspace-write"}]`, "contradictory"},
		{"duplicate id", `[{"id":"d","host_path":"/no/a","read_only":true,"min_access":"read-only"},{"id":"d","host_path":"/no/b","read_only":true,"min_access":"read-only"}]`, "more than once"},
		{"duplicate host path", `[{"id":"d","host_path":"/no/a","read_only":true,"min_access":"read-only"},{"id":"e","host_path":"/no/a","read_only":true,"min_access":"read-only"}]`, "share host_path"},
		{"mount nests workspace", `[{"id":"d","host_path":"NESTROOT","read_only":true,"min_access":"read-only"}]`, "overlaps the main workspace"},
		{"workspace nests mount", `[{"id":"d","host_path":"` + filepath.Dir(dir) + `","read_only":true,"min_access":"read-only"}]`, "overlaps the main workspace"},
		{"mount nests mount", `[{"id":"d","host_path":"/no/nest","read_only":true,"min_access":"read-only"},{"id":"e","host_path":"/no/nest/inner","read_only":true,"min_access":"read-only"}]`, "must not contain another"},
		{"extra field", `[{"id":"d","host_path":"/no/such","read_only":true,"min_access":"read-only","evil":1}]`, "unknown field"},
		{"missing field", `[{"id":"d","host_path":"/no/such","read_only":true}]`, "min_access"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var err error
			if strings.Contains(tc.mounts, "NESTROOT") {
				err = mkWithRoot(tc.mounts, func(root string) string {
					return strings.ReplaceAll(tc.mounts, "NESTROOT", root+"/sub")
				})
			} else {
				err = mk(tc.mounts)
			}
			if err == nil {
				t.Fatalf("%s was accepted", tc.name)
			}
			if tc.name == "mount nests workspace" && manifestRoot == "" {
				t.Fatal("root probe did not run")
			}
			if !contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not name %q", err, tc.want)
			}
		})
	}
}

func contains(have, want string) bool {
	return len(have) >= len(want) && (func() bool {
		for i := 0; i+len(want) <= len(have); i++ {
			if have[i:i+len(want)] == want {
				return true
			}
		}
		return false
	})()
}

func mountPolicy(mounts ...Mount) Policy {
	srv := filepath.Join(t2dir, "srv")
	return Policy{
		Profile:       ProfilePi,
		WorkerMount:   WorkerMountPath,
		SnapshotRoot:  srv,
		AllowedRoots:  []string{WorkerMountPath},
		DefaultCwd:    WorkerMountPath,
		WorkspaceKind: WorkspaceKindCopy,
		AccessCeiling: AccessOps,
		Mounts:        mounts,
	}
}

var t2dir string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "w2policy")
	if err != nil {
		panic(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "srv", "sub"), 0o755); err != nil {
		panic(err)
	}
	t2dir = dir
	os.Exit(m.Run())
}

func TestCheckDirForMountMatrix(t *testing.T) {
	root := t.TempDir()
	docs := filepath.Join(root, "docs")
	build := filepath.Join(root, "build")
	for _, dir := range []string{docs, filepath.Join(build, "sub")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	p := mountPolicy(
		Mount{ID: "docs", HostPath: docs, ReadOnly: true, MinAccess: AccessReadOnly},
		Mount{ID: "build", HostPath: build, MinAccess: AccessWorkspaceWrite},
	)
	if _, err := p.CheckDirFor("/mounts/docs", AccessReadOnly); err != nil {
		t.Fatalf("read-only into read-only mount refused: %v", err)
	}
	if _, err := p.CheckDirFor("/mounts/build/sub", AccessWorkspaceWrite); err != nil {
		t.Fatalf("workspace-write into writable mount refused: %v", err)
	}
	if _, err := p.CheckDirFor("/mounts/build", AccessReadOnly); err == nil {
		t.Fatal("read-only into workspace-write mount was admitted")
	}
	if _, err := p.CheckDirFor("/mounts/nope", AccessOps); err == nil {
		t.Fatal("unknown mount path was admitted")
	}
	if _, err := p.CheckDirFor("/workspace/sub", AccessReadOnly); err != nil {
		t.Fatalf("main workspace path refused: %v", err)
	}
}

func TestMountPathEscapeRefused(t *testing.T) {
	// A path that looks like a mount but climbs out via spelling is judged on
	// the resolved host path; /mounts/docs/../build must not admit the docs
	// mount's RO check to the build tree spelling.
	p := mountPolicy(Mount{ID: "docs", HostPath: "/host/docs", ReadOnly: true, MinAccess: AccessReadOnly})
	// lexical sibling via .. is mapped to /host/build which is outside the
	// docs mount; the containment check must refuse it.
	if _, err := p.CheckDirFor("/mounts/docs/../build", AccessReadOnly); err == nil {
		t.Fatal("mount-relative escape was admitted")
	}
}
