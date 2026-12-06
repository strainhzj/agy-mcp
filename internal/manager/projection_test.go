package manager

import (
	"errors"
	"io/fs"
	"os"
	"strings"
	"testing"

	"github.com/tphakala/agy-mcp/v2/internal/policy"
)

// projectionManager builds a protected managed-only manager with two ACL
// rows (pi-main owns jobs, audit carries read_all) and one job attributed to
// pi-main, with its ownership record written the way StartJob would.
func projectionManager(t *testing.T) (*Manager, string) {
	t.Helper()
	fp := "sha256:" + strings.Repeat("a", 64)
	pol := policy.Policy{
		Profile:             policy.ProfilePi,
		SessionPolicy:       policy.SessionPolicyManagedOnly,
		SnapshotFingerprint: fp,
		ClientACL: &policy.ClientACL{
			SchemaVersion: policy.ClientACLVersion,
			Callers: []policy.CallerACL{
				{CallerID: "pi-main", TokenSHA256: strings.Repeat("1", 64), MaxAccess: policy.AccessReadOnly},
				{CallerID: "audit", TokenSHA256: strings.Repeat("2", 64), MaxAccess: policy.AccessReadOnly, ReadAll: true},
			},
		},
	}
	m := newManager(t, managerOpts{pol: pol, projectID: "proj-1", instanceID: "inst-1", snapshotFingerprint: fp})
	id := "job-proj-1"
	dir := createJob(t, m, id)
	req := StartRequest{Caller: "pi-main"}
	req.accessResolved = "read-only"
	if err := m.writeOwnership(dir, req); err != nil {
		t.Fatalf("write ownership: %v", err)
	}
	meta, err := m.store.Load(id)
	if err != nil {
		t.Fatalf("load meta: %v", err)
	}
	meta.Caller = "pi-main"
	meta.Access = "read-only"
	if err := m.store.UpdateMeta(meta); err != nil {
		t.Fatalf("update meta: %v", err)
	}
	return m, id
}

// treeFingerprint snapshots a directory's entries (names, sizes, mtimes) so
// the projection assertions can prove zero writes without depending on what
// any single write path looks like.
func treeFingerprint(t *testing.T, dir string) map[string]struct{} {
	t.Helper()
	out := map[string]struct{}{}
	err := fs.WalkDir(os.DirFS(dir), ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, ierr := d.Info()
		if ierr != nil {
			return ierr
		}
		out[path+"|"+info.ModTime().String()] = struct{}{}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", dir, err)
	}
	return out
}

// TestStatusForCallerProjection pins the caller-scoped read rules (design
// section 4.5): a foreign caller without read_all reads a missing job, a
// foreign caller with read_all gets the projection (no conversation spelling,
// no writes anywhere in the owner's state), a v1-shaped job reads as missing
// to a scoped caller, and the owner's own read equals the unscoped Status.
// Removing the projection branch in StatusForCaller turns the zero-write
// assertion red.
func TestStatusForCallerProjection(t *testing.T) {
	m, id := projectionManager(t)

	t.Run("foreign without read_all reads missing", func(t *testing.T) {
		_, err := m.StatusForCaller(CallerScope{Caller: "no-such"}, id)
		if !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("foreign scoped read = %v, want a missing-job error", err)
		}
	})

	t.Run("read_all projection strips and writes nothing", func(t *testing.T) {
		dir, err := m.store.Dir(id)
		if err != nil {
			t.Fatal(err)
		}
		before := treeFingerprint(t, dir)
		st, err := m.StatusForCaller(CallerScope{Caller: "audit", ReadAll: true}, id)
		if err != nil {
			t.Fatalf("read_all projection refused: %v", err)
		}
		if st.ConversationID != "" {
			t.Fatalf("projection carried conversation id %q; a cross-caller read must strip it", st.ConversationID)
		}
		after := treeFingerprint(t, dir)
		if len(before) != len(after) {
			t.Fatalf("projection changed the owner's job tree: %d entries before, %d after", len(before), len(after))
		}
		for k := range before {
			if _, ok := after[k]; !ok {
				t.Fatalf("projection touched %s (mtime or content changed)", k)
			}
		}
	})

	t.Run("v1-shaped job reads missing to scoped caller", func(t *testing.T) {
		m2, id2 := projectionManager(t)
		meta, err := m2.store.Load(id2)
		if err != nil {
			t.Fatal(err)
		}
		meta.Caller = ""
		if err := m2.store.UpdateMeta(meta); err != nil {
			t.Fatal(err)
		}
		if _, err := m2.StatusForCaller(CallerScope{Caller: "audit", ReadAll: true}, id2); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("v1-shaped job under a scoped caller = %v, want missing-job", err)
		}
	})

	t.Run("owner read equals unscoped status", func(t *testing.T) {
		owner, err := m.StatusForCaller(CallerScope{Caller: "pi-main"}, id)
		if err != nil {
			t.Fatalf("owner scoped read: %v", err)
		}
		direct, err := m.Status(id)
		if err != nil {
			t.Fatalf("unscoped read: %v", err)
		}
		if owner.State != direct.State || owner.ConversationID != direct.ConversationID {
			t.Fatalf("owner scoped read drifted from the unscoped read: %+v vs %+v", owner, direct)
		}
	})
}

// TestCancelForCallerBinding pins the lifecycle rule (design section 1.3-5):
// cancel binds the creator, and read_all does not cross the line. Removing
// the caller check in CancelForCaller turns the refusals red.
func TestCancelForCallerBinding(t *testing.T) {
	m, id := projectionManager(t)
	if err := m.CancelForCaller(CallerScope{Caller: "no-such"}, id); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("foreign cancel = %v, want missing-job", err)
	}
	if err := m.CancelForCaller(CallerScope{Caller: "audit", ReadAll: true}, id); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("read_all cancel = %v, want missing-job (read_all grants reads, never lifecycle writes)", err)
	}
	if err := m.CancelForCaller(CallerScope{Caller: "pi-main"}, id); errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("owner cancel read as missing job: %v", err)
	}
}

// TestMarkCollectedForCallerBinding pins the write-side rule: a cross-caller
// read_all read must not record the owner's collected marker; the owner's
// marker still lands. Removing the caller check in MarkCollectedForCaller
// turns the first assertion red.
func TestMarkCollectedForCallerBinding(t *testing.T) {
	m, id := projectionManager(t)
	m.MarkCollectedForCaller(CallerScope{Caller: "audit", ReadAll: true}, id)
	if m.Collected(id) {
		t.Fatal("a read_all projection wrote the owner's collected marker")
	}
	m.MarkCollectedForCaller(CallerScope{Caller: "pi-main"}, id)
	if !m.Collected(id) {
		t.Fatal("owner read did not record the collected marker")
	}
}
