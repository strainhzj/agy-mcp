package opsd

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"time"
)

// Client is the control-plane HTTP client for ctl.sock. Job sockets remain a
// worker concern; W1 uses ctl only for job registration, terminal drain and
// reconciliation/retirement.
type Client struct {
	socket string
	http   *http.Client
}

func NewClient(socket string) *Client {
	return &Client{socket: socket, http: &http.Client{Timeout: 35 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		},
	}}}
}

func (c *Client) post(ctx context.Context, path string, body, out any) error {
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://opsd"+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		var failure struct {
			Error string `json:"error"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&failure)
		return fmt.Errorf("opsd %s: %s", path, failure.Error)
	}
	if out != nil {
		return json.NewDecoder(resp.Body).Decode(out)
	}
	return nil
}

// EnsureJob registers an ops job before its supervisor starts and returns
// the job's gateway socket path as the daemon announced it. The path is a
// liveness signal, not an authority: the manager only checks it is present
// (an ops job whose daemon opened no socket would spawn a worker that can
// never reach its gateway), and the worker view never sees the host
// spelling - the launcher binds the job's own socket at a fixed in-namespace
// path.
func (c *Client) EnsureJob(ctx context.Context, jobID string) (string, error) {
	var out struct {
		Socket string `json:"socket"`
	}
	err := c.post(ctx, "/jobs/open", map[string]string{"job_id": jobID}, &out)
	return out.Socket, err
}

// TerminalJob closes admission, drains the ledger and returns the persistent
// drain result. domainEmpty is evaluated by the daemon's configured checker.
func (c *Client) TerminalJob(ctx context.Context, jobID string) (DrainResult, error) {
	var result DrainResult
	err := c.post(ctx, "/jobs/terminal", map[string]string{"job_id": jobID}, &result)
	return result, err
}

// JobClient speaks to one job socket. The socket path is not an authority by
// itself: the daemon also checks the HMAC ticket's embedded job id.
type JobClient struct {
	jobID string
	*Client
}

func NewJobClient(socket, jobID string) *JobClient {
	return &JobClient{jobID: jobID, Client: NewClient(socket)}
}

func (c *JobClient) IssueSystemd(ctx context.Context, action SystemdAction, ttl time.Duration) (string, error) {
	var out struct {
		Ticket string `json:"ticket"`
	}
	err := c.post(ctx, "/issue", map[string]any{"job_id": c.jobID, "kind": action.Kind, "unit": action.Unit, "ttl_seconds": int64(ttl / time.Second)}, &out)
	return out.Ticket, err
}

func (c *JobClient) IssueScript(ctx context.Context, name string, ttl time.Duration) (string, error) {
	var out struct {
		Ticket string `json:"ticket"`
	}
	err := c.post(ctx, "/issue", map[string]any{"job_id": c.jobID, "script": name, "ttl_seconds": int64(ttl / time.Second)}, &out)
	return out.Ticket, err
}

func (c *JobClient) ExecuteSystemd(ctx context.Context, ticket string, action SystemdAction) (ActionResult, error) {
	var out ActionResult
	err := c.post(ctx, "/systemd/execute", map[string]any{"ticket": ticket, "kind": action.Kind, "unit": action.Unit}, &out)
	return out, err
}

func (c *JobClient) ExecuteScript(ctx context.Context, ticket, name string) (ActionResult, error) {
	var out ActionResult
	err := c.post(ctx, "/script/execute", map[string]string{"ticket": ticket, "name": name}, &out)
	return out, err
}

// Status reads the ledger snapshot.
func (c *Client) Status(ctx context.Context) (Status, error) {
	var status Status
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://opsd/status", nil)
	if err != nil {
		return status, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return status, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return status, fmt.Errorf("opsd status: %s", resp.Status)
	}
	err = json.NewDecoder(resp.Body).Decode(&status)
	return status, err
}
