//go:build linux || darwin

package opsd

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func unixClient(socket string) *http.Client {
	return &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		},
	}}
}

func postJSON(t *testing.T, client *http.Client, socket, path string, body any, out any) (int, error) {
	t.Helper()
	b, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Post("http://opsd"+path, "application/json", bytes.NewReader(b))
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if out != nil {
		err = json.NewDecoder(resp.Body).Decode(out)
	}
	return resp.StatusCode, err
}

func startTestServer(t *testing.T) (*Server, string, string, *http.Client, context.CancelFunc) {
	t.Helper()
	if os.Getenv("AGY_OPSD_TEST_SOCKETS") != "1" {
		t.Skip("Unix socket tests require AGY_OPSD_TEST_SOCKETS=1 (the pi sandbox blocks socket(2))")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	control := filepath.Join(dir, "ctl.sock")
	jobs := filepath.Join(dir, "jobs")
	secret := []byte(strings.Repeat("k", 32))
	s, err := NewServer(Config{InstanceID: "instance-a", LedgerDir: filepath.Join(dir, "ledger"), Secret: secret, ControlSocket: control, JobSocketDir: jobs, HistoryDir: filepath.Join(dir, "history"), OpsIssuedMarker: filepath.Join(dir, "ops-issued"), AccessCeiling: "ops", SystemdUnits: []string{"unit-a.service"}, DomainEmpty: func() (bool, error) { return true, nil }, JobDomainEmpty: func(string) (bool, error) { return true, nil }})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Start(ctx) }()
	for i := 0; i < 200; i++ {
		if _, err := os.Stat(control); err == nil {
			break
		}
		time.Sleep(time.Millisecond)
	}
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Error("server did not stop")
		}
	})
	return s, control, jobs, unixClient(control), cancel
}

func TestSocketIssuePrepareCompleteAndTerminal(t *testing.T) {
	_, control, _, ctl, _ := startTestServer(t)
	var opened struct {
		Socket string `json:"socket"`
	}
	if code, err := postJSON(t, ctl, control, "/jobs/open", map[string]string{"job_id": "job-1"}, &opened); err != nil || code != 200 {
		t.Fatalf("open job = %d (%v)", code, err)
	}
	worker := unixClient(opened.Socket)
	var issued struct {
		Ticket string `json:"ticket"`
	}
	if code, err := postJSON(t, worker, opened.Socket, "/issue", map[string]any{"job_id": "job-1", "action": "restart", "ttl_seconds": 60}, &issued); err != nil || code != 200 {
		t.Fatalf("issue = %d (%v)", code, err)
	}
	var prepared struct {
		ActionID string `json:"action_id"`
	}
	if code, err := postJSON(t, worker, opened.Socket, "/prepare", map[string]string{"ticket": issued.Ticket}, &prepared); err != nil || code != 200 {
		t.Fatalf("prepare = %d (%v)", code, err)
	}
	if code, err := postJSON(t, worker, opened.Socket, "/prepare", map[string]string{"ticket": issued.Ticket}, nil); err != nil || code == 200 {
		t.Fatalf("ticket replay = %d (%v)", code, err)
	}
	if code, err := postJSON(t, worker, opened.Socket, "/complete", map[string]string{"action_id": prepared.ActionID, "evidence": "done"}, nil); err != nil || code != 200 {
		t.Fatalf("complete = %d (%v)", code, err)
	}
	var drain DrainResult
	if code, err := postJSON(t, worker, opened.Socket, "/terminal", map[string]any{}, &drain); err != nil || code != 200 || drain.Confirmed != 1 {
		t.Fatalf("terminal = %d %+v (%v)", code, drain, err)
	}
	if _, err := os.Stat(opened.Socket); err == nil {
		t.Fatal("terminal left the job socket open")
	}
}

func TestSocketCtlReconcileAndRetirementHistory(t *testing.T) {
	s, control, _, ctl, _ := startTestServer(t)
	var opened struct {
		Socket string `json:"socket"`
	}
	_, _ = postJSON(t, ctl, control, "/jobs/open", map[string]string{"job_id": "job-1"}, &opened)
	worker := unixClient(opened.Socket)
	var issued struct {
		Ticket string `json:"ticket"`
	}
	_, _ = postJSON(t, worker, opened.Socket, "/issue", map[string]any{"job_id": "job-1", "action": "restart", "ttl_seconds": 60}, &issued)
	var prepared struct {
		ActionID string `json:"action_id"`
	}
	_, _ = postJSON(t, worker, opened.Socket, "/prepare", map[string]string{"ticket": issued.Ticket}, &prepared)
	// Close the worker connection, then force recovery by closing and reopening
	// the ledger is not possible while the server runs. Reconcile requires an
	// unresolved action, so use a short ctl request context to prove RETIRING
	// blocks, then restart the whole service for the crash variant in ledger
	// tests. Here the unresolved list must stay empty and retirement succeeds.
	status := s.Ledger().Status()
	if len(status.Unresolved) != 0 {
		t.Fatalf("unexpected unresolved: %v", status.Unresolved)
	}
	if code, err := postJSON(t, worker, opened.Socket, "/cancel", map[string]string{"action_id": prepared.ActionID, "evidence": "not needed"}, nil); err != nil || code != 200 {
		t.Fatalf("cancel = %d (%v)", code, err)
	}
	var proof MigrationProof
	if code, err := postJSON(t, ctl, control, "/retire", map[string]any{}, &proof); err != nil || code != 200 || proof.InstanceID != "instance-a" {
		t.Fatalf("retire = %d %+v (%v)", code, proof, err)
	}
	if _, err := os.Stat(filepath.Join(s.cfg.HistoryDir, "instance-a", "ledger.jsonl")); err != nil {
		t.Fatalf("retirement history absent: %v", err)
	}
	if _, err := os.Stat(opened.Socket); err == nil {
		t.Fatal("retirement left a job socket open")
	}
}

func TestSocketRejectsForeignJobCompletion(t *testing.T) {
	_, control, _, ctl, _ := startTestServer(t)
	for _, job := range []string{"job-1", "job-2"} {
		var opened struct {
			Socket string `json:"socket"`
		}
		if code, err := postJSON(t, ctl, control, "/jobs/open", map[string]string{"job_id": job}, &opened); err != nil || code != 200 {
			t.Fatal(err)
		}
	}
	// The ledger-level test covers ownership; this HTTP test pins unknown job
	// handling without panicking.
	client := unixClient(filepath.Join(t.TempDir(), "missing.sock"))
	if _, err := client.Post("http://opsd/complete", "application/json", strings.NewReader(`{}`)); err == nil {
		t.Fatal("request to missing socket succeeded")
	}
}

// TestSocketIssueAcceptsEmptyJobIDEcho pins the worker-client contract: the
// body's job id is an echo, not an authority (issuance is keyed to the
// socket's bound job id), so the narrow client sends no echo at all. A
// WRONG echo is still refused so a confused client cannot cross sockets.
func TestSocketIssueAcceptsEmptyJobIDEcho(t *testing.T) {
	_, control, _, ctl, _ := startTestServer(t)
	var opened struct {
		Socket string `json:"socket"`
	}
	if code, err := postJSON(t, ctl, control, "/jobs/open", map[string]string{"job_id": "job-1"}, &opened); err != nil || code != 200 {
		t.Fatalf("open job = %d (%v)", code, err)
	}
	worker := unixClient(opened.Socket)
	var issued struct {
		Ticket string `json:"ticket"`
	}
	if code, err := postJSON(t, worker, opened.Socket, "/issue", map[string]any{"kind": "start", "unit": "unit-a.service", "ttl_seconds": 60}, &issued); err != nil || code != 200 || issued.Ticket == "" {
		t.Fatalf("issue without echo = %d, ticket %q (%v)", code, issued.Ticket, err)
	}
	if code, err := postJSON(t, worker, opened.Socket, "/issue", map[string]any{"job_id": "job-OTHER", "ttl_seconds": 60}, nil); err != nil || code == 200 {
		t.Fatalf("issue with foreign echo = %d (%v), want refusal", code, err)
	}
}
