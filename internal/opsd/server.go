package opsd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Config configures the minimal gateway service. W3 adds the action
// whitelist and script execution domain; W1 only admits and accounts for
// prepared actions.
type Config struct {
	InstanceID      string
	LedgerDir       string
	Secret          []byte
	ControlSocket   string
	JobSocketDir    string
	HistoryDir      string
	OpsIssuedMarker string
	DomainEmpty     func() (bool, error)
	JobDomainEmpty  func(string) (bool, error)
}

// Server exposes ctl.sock to the outer control plane and one Unix socket per
// ops job to workers. Filesystem permissions are the ctl boundary; job
// requests additionally require a job-bound one-time HMAC ticket.
type Server struct {
	cfg    Config
	ledger *Ledger
	mu     sync.Mutex
	jobs   map[string]*jobSocket
}

type jobSocket struct {
	listener net.Listener
	server   *http.Server
}

// NewServer opens the authoritative ledger and prepares the service.
func NewServer(cfg Config) (*Server, error) {
	if cfg.DomainEmpty == nil || cfg.JobDomainEmpty == nil {
		return nil, fmt.Errorf("instance and per-job domain-empty checkers are required")
	}
	if !filepath.IsAbs(cfg.ControlSocket) || !filepath.IsAbs(cfg.JobSocketDir) {
		return nil, fmt.Errorf("socket paths must be absolute")
	}
	ledger, err := OpenLedger(cfg.LedgerDir, cfg.InstanceID, cfg.Secret)
	if err != nil {
		return nil, err
	}
	if cfg.OpsIssuedMarker == "" || !filepath.IsAbs(cfg.OpsIssuedMarker) {
		ledger.Close()
		return nil, fmt.Errorf("ops-issued marker must be an absolute path")
	}
	ledger.SetIssuedMarker(cfg.OpsIssuedMarker)
	if ledger.OpsIssued() {
		if err := writeIssuedMarker(cfg.OpsIssuedMarker); err != nil {
			ledger.Close()
			return nil, err
		}
	}
	if err := os.MkdirAll(cfg.JobSocketDir, 0o700); err != nil {
		ledger.Close()
		return nil, err
	}
	return &Server{cfg: cfg, ledger: ledger, jobs: map[string]*jobSocket{}}, nil
}

// Ledger exposes the read-only state to the control-plane integration.
func (s *Server) Ledger() *Ledger { return s.ledger }

// Start serves until ctx is cancelled. It refuses stale sockets only after
// the exclusive ledger writer lock has been acquired.
func (s *Server) Start(ctx context.Context) error {
	if err := os.MkdirAll(filepath.Dir(s.cfg.ControlSocket), 0o700); err != nil {
		return err
	}
	_ = os.Remove(s.cfg.ControlSocket)
	entries, _ := os.ReadDir(s.cfg.JobSocketDir)
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".sock") {
			_ = os.Remove(filepath.Join(s.cfg.JobSocketDir, entry.Name()))
		}
	}
	control, err := net.Listen("unix", s.cfg.ControlSocket)
	if err != nil {
		return err
	}
	if err := os.Chmod(s.cfg.ControlSocket, 0o600); err != nil {
		control.Close()
		return err
	}
	defer control.Close()
	controlServer := &http.Server{Handler: s.controlHandler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second}
	errCh := make(chan error, 1)
	go func() { errCh <- controlServer.Serve(control) }()
	<-ctx.Done()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = controlServer.Shutdown(shutdownCtx)
	s.closeAllJobs()
	_ = s.ledger.Close()
	if err := <-errCh; err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// Close is the non-blocking test/embedding shutdown path.
func (s *Server) Close() error {
	s.closeAllJobs()
	return s.ledger.Close()
}

func (s *Server) controlHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /jobs/open", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			JobID string `json:"job_id"`
		}
		if err := decodeRequest(r, &in); err != nil {
			writeError(w, err)
			return
		}
		if err := s.ledger.EnsureJob(in.JobID); err != nil {
			writeError(w, err)
			return
		}
		if err := s.openJobSocket(in.JobID); err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, map[string]string{"socket": s.jobSocketPath(in.JobID)})
	})
	mux.HandleFunc("POST /jobs/terminal", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			JobID string `json:"job_id"`
		}
		if err := decodeRequest(r, &in); err != nil {
			writeError(w, err)
			return
		}
		if err := s.ledger.BeginTerminal(in.JobID); err != nil {
			writeError(w, err)
			return
		}
		s.closeJobSocket(in.JobID)
		drain, err := s.ledger.DrainTerminal(r.Context(), in.JobID, func() (bool, error) { return s.cfg.JobDomainEmpty(in.JobID) })
		if err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, drain)
	})
	mux.HandleFunc("GET /status", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, s.ledger.Status()) })
	mux.HandleFunc("POST /reconcile", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			ActionID string `json:"action_id"`
			State    string `json:"state"`
			Evidence string `json:"evidence"`
		}
		if err := decodeRequest(r, &in); err != nil {
			writeError(w, err)
			return
		}
		if err := s.ledger.Reconcile(in.ActionID, in.State, in.Evidence); err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, map[string]bool{"ok": true})
	})
	mux.HandleFunc("POST /retire", func(w http.ResponseWriter, r *http.Request) {
		if err := s.ledger.BeginRetire(); err != nil {
			writeError(w, err)
			return
		}
		s.closeAllJobs()
		proof, err := s.ledger.FinishRetire(r.Context(), s.cfg.DomainEmpty)
		if err != nil {
			writeError(w, err)
			return
		}
		if err := s.archiveProof(proof); err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, proof)
	})
	return mux
}

func (s *Server) jobHandler(jobID string) http.Handler {
	mux := http.NewServeMux()
	requireOpen := func(w http.ResponseWriter, r *http.Request) bool {
		if s.ledger.JobProtocol(jobID) != JobOpen {
			writeError(w, ErrClosed)
			return false
		}
		return true
	}
	mux.HandleFunc("POST /issue", func(w http.ResponseWriter, r *http.Request) {
		if !requireOpen(w, r) {
			return
		}
		var in struct {
			JobID  string `json:"job_id"`
			Action string `json:"action"`
			TTL    int64  `json:"ttl_seconds"`
		}
		if err := decodeRequest(r, &in); err != nil {
			writeError(w, err)
			return
		}
		if in.JobID != jobID || in.TTL <= 0 {
			writeError(w, ErrInvalidTicket)
			return
		}
		ticket, err := s.ledger.IssueTicket(jobID, in.Action, time.Duration(in.TTL)*time.Second)
		if err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, map[string]string{"ticket": ticket})
	})
	mux.HandleFunc("POST /prepare", func(w http.ResponseWriter, r *http.Request) {
		if !requireOpen(w, r) {
			return
		}
		var in struct {
			Ticket string `json:"ticket"`
		}
		if err := decodeRequest(r, &in); err != nil {
			writeError(w, err)
			return
		}
		lease, err := s.ledger.Prepare(in.Ticket)
		if err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, map[string]string{"action_id": lease.actionID})
	})
	mux.HandleFunc("POST /complete", func(w http.ResponseWriter, r *http.Request) { s.actionHandler(jobID, ActionConfirmed, w, r) })
	mux.HandleFunc("POST /cancel", func(w http.ResponseWriter, r *http.Request) { s.actionHandler(jobID, ActionCancelled, w, r) })
	mux.HandleFunc("POST /terminal", func(w http.ResponseWriter, r *http.Request) {
		if err := s.ledger.BeginTerminal(jobID); err != nil {
			writeError(w, err)
			return
		}
		s.closeJobListener(jobID)
		drain, err := s.ledger.DrainTerminal(r.Context(), jobID, func() (bool, error) { return s.cfg.JobDomainEmpty(jobID) })
		if err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, drain)
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		}
		s.closeJobSocket(jobID)
	})
	return mux
}

func (s *Server) actionHandler(jobID, state string, w http.ResponseWriter, r *http.Request) {
	var in struct {
		ActionID string `json:"action_id"`
		Evidence string `json:"evidence"`
	}
	if err := decodeRequest(r, &in); err != nil {
		writeError(w, err)
		return
	}
	if err := s.ledger.CompleteAction(jobID, in.ActionID, state, in.Evidence); err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func (s *Server) openJobSocket(jobID string) error {
	if !safeID(jobID) {
		return fmt.Errorf("invalid job id")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if existing := s.jobs[jobID]; existing != nil {
		return nil
	}
	path := s.jobSocketPath(jobID)
	_ = os.Remove(path)
	listener, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		listener.Close()
		return err
	}
	httpServer := &http.Server{Handler: s.jobHandler(jobID), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second}
	s.jobs[jobID] = &jobSocket{listener: listener, server: httpServer}
	go func() { _ = httpServer.Serve(listener) }()
	return nil
}

func (s *Server) closeJobListener(jobID string) {
	s.mu.Lock()
	job := s.jobs[jobID]
	s.mu.Unlock()
	if job != nil {
		_ = job.listener.Close()
		_ = os.Remove(s.jobSocketPath(jobID))
	}
}

func (s *Server) closeJobSocket(jobID string) {
	s.mu.Lock()
	job := s.jobs[jobID]
	delete(s.jobs, jobID)
	s.mu.Unlock()
	if job != nil {
		_ = job.server.Close()
		_ = job.listener.Close()
		_ = os.Remove(s.jobSocketPath(jobID))
	}
}

func (s *Server) closeAllJobs() {
	s.mu.Lock()
	ids := make([]string, 0, len(s.jobs))
	for id := range s.jobs {
		ids = append(ids, id)
	}
	s.mu.Unlock()
	for _, id := range ids {
		s.closeJobSocket(id)
	}
}

func (s *Server) jobSocketPath(jobID string) string {
	return filepath.Join(s.cfg.JobSocketDir, jobID+".sock")
}

func (s *Server) archiveProof(proof MigrationProof) error {
	dir := filepath.Join(s.cfg.HistoryDir, proof.InstanceID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	proofJSON, err := json.MarshalIndent(proof, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "migration-proof.json"), proofJSON, 0o600); err != nil {
		return err
	}
	src, err := os.Open(s.ledger.walPath)
	if err != nil {
		return err
	}
	defer src.Close()
	dst, err := os.OpenFile(filepath.Join(dir, "ledger.jsonl"), os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(dst, src); err != nil {
		dst.Close()
		return err
	}
	if err := dst.Sync(); err != nil {
		dst.Close()
		return err
	}
	return dst.Close()
}

func decodeRequest(r *http.Request, target any) error {
	r.Body = http.MaxBytesReader(nil, r.Body, 1<<20)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(target); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return fmt.Errorf("trailing request data")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(value)
}

func writeError(w http.ResponseWriter, err error) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadRequest)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
}
