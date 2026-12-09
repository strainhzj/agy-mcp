//go:build linux || darwin

package opsd

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type fakeScriptRunner struct {
	calls  int
	result ScriptExecution
	err    error
}

func (f *fakeScriptRunner) ExecuteScript(_ context.Context, script RegisteredScript) (ScriptExecution, error) {
	f.calls++
	if len(script.FixedArgv) != 1 || script.FixedArgv[0] != "fixed" {
		return ScriptExecution{}, errors.New("unexpected argv")
	}
	return f.result, f.err
}

func writeExecutable(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
}

func validScriptSpec(path string) ScriptSpec {
	return ScriptSpec{
		Name:       "deploy",
		Path:       path,
		FixedArgv:  []string{"fixed"},
		UID:        1001,
		GID:        1001,
		NoNewPrivs: true,
	}
}

func TestScriptRegistrationRecordsIdentityAndRejectsPathTraversal(t *testing.T) {
	root := t.TempDir()
	// The shared host tree carries default ACLs that land group-write on
	// freshly created directories; the registry's policy check reads the
	// permission bits, so pin the root to owner-only here too.
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "deploy")
	writeExecutable(t, path, "#!/bin/sh\nexit 0\n")
	registry, err := NewScriptRegistry(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	registered, err := registry.Register(validScriptSpec(path))
	if err != nil {
		t.Fatal(err)
	}
	if registered.Inode == 0 || registered.ContentSHA256 == "" || registered.Size == 0 {
		t.Fatalf("registration omitted identity: %+v", registered)
	}
	if err := registry.CheckFresh(registered); err != nil {
		t.Fatal(err)
	}
	bad := validScriptSpec(filepath.Join(root, "..", "outside"))
	if _, err := registry.Register(bad); err == nil || (!strings.Contains(err.Error(), "traversal") && !strings.Contains(err.Error(), "outside")) {
		t.Fatalf("path traversal = %v", err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := registry.Register(validScriptSpec(link)); err == nil {
		t.Fatal("symlink script was registered")
	}
}

func TestScriptChangeRequiresExplicitReregistration(t *testing.T) {
	root := t.TempDir()
	// The shared host tree carries default ACLs that land group-write on
	// freshly created directories; the registry's policy check reads the
	// permission bits, so pin the root to owner-only here too.
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "deploy")
	writeExecutable(t, path, "#!/bin/sh\nexit 0\n")
	registry, err := NewScriptRegistry(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	registered, err := registry.Register(validScriptSpec(path))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("#!/bin/sh\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := registry.CheckFresh(registered); err == nil || !errors.Is(err, ErrScriptChanged) {
		t.Fatalf("changed script check = %v", err)
	}
	updated, err := registry.Register(validScriptSpec(path))
	if err != nil {
		t.Fatal(err)
	}
	if updated.ContentSHA256 == registered.ContentSHA256 {
		t.Fatal("explicit re-registration did not record the new digest")
	}
}

func TestScriptPolicyRequiresFixedDomainAndEmptyFiveCapabilitySets(t *testing.T) {
	path := filepath.Join(t.TempDir(), "deploy")
	cases := []ScriptSpec{
		{Name: "x", Path: path, UID: 0, GID: 1001, NoNewPrivs: true},
		{Name: "x", Path: path, UID: 1001, GID: 1001},
		{Name: "x", Path: path, UID: 1001, GID: 1001, NoNewPrivs: true, Capabilities: CapabilitySet{Effective: []string{"CAP_NET_ADMIN"}}},
		{Name: "x", Path: path, UID: 1001, GID: 1001, NoNewPrivs: true, SupplementaryGroups: []uint32{0}},
	}
	for i, spec := range cases {
		if err := validateScriptSpec(spec); err == nil {
			t.Fatalf("case %d accepted unsafe script domain", i)
		}
	}
}

func TestScriptGatewayUsesRegisteredFixedArgvAndAuditsExit(t *testing.T) {
	root := t.TempDir()
	// The shared host tree carries default ACLs that land group-write on
	// freshly created directories; the registry's policy check reads the
	// permission bits, so pin the root to owner-only here too.
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "deploy")
	writeExecutable(t, path, "#!/bin/sh\nexit 0\n")
	runner := &fakeScriptRunner{result: ScriptExecution{ExitCode: 17, Evidence: "failed"}}
	registry, err := NewScriptRegistry(root, runner)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := registry.Register(validScriptSpec(path)); err != nil {
		t.Fatal(err)
	}
	ledger, _, _ := testLedger(t)
	if err := ledger.EnsureJob("job-script"); err != nil {
		t.Fatal(err)
	}
	gateway, err := NewGateway(ledger, nil, nil, registry, nil)
	if err != nil {
		t.Fatal(err)
	}
	ticket, err := gateway.IssueScriptTicket("job-script", "deploy", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	result, err := gateway.ExecuteScript(context.Background(), "job-script", ticket, "deploy")
	if err != nil || result.Outcome != OutcomeFailed || runner.calls != 1 {
		t.Fatalf("script result = %+v, calls=%d, err=%v", result, runner.calls, err)
	}
}
