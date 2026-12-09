package supervisor

import (
	"errors"
	"os"
	"sync"
)

// errHandshakeReleased is returned by the idempotent release guard.
var errHandshakeReleased = errors.New("handshake already released")

// handshake is the fd3 channel between the supervisor and the worker's
// generated wrapper (design section 4.4-2): the supervisor holds the write
// end, the wrapper's read end arrives in the worker as fd 3 - bubblewrap
// passes extra descriptors through unchanged, including through two nested
// layers (MEASURED, W0-7) - and the wrapper blocks on it before exec'ing agy.
// The supervisor releases the worker with 'G' once its pre-release checks
// pass; closing without writing (EOF) refuses it. Either way the wrapper's
// dd reads exactly one byte or EOF and exits, so the worker can never start
// with unvetted authority.
type handshake struct {
	child *os.File // the worker's fd 3
	pw    *os.File // the supervisor's write end

	childOnce sync.Once
	once      sync.Once
	wroteG    bool
}

// newHandshake builds the pipe pair.
func newHandshake() (*handshake, error) {
	pr, pw, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	return &handshake{child: pr, pw: pw}, nil
}

// closeChild drops the supervisor's own copy of the worker's fd 3
// (idempotent). SpawnIntoCgroup has dup'd the descriptor into the child by
// then, so the parent's copy is dead weight - and because every holder of a
// pipe keeps it alive, an unclosed copy would keep a refused wrapper's read
// from ever seeing EOF.
func (h *handshake) closeChild() {
	h.childOnce.Do(func() {
		if h.child != nil {
			_ = h.child.Close()
		}
	})
}

// release ends the handshake exactly once: pass writes 'G' before closing
// (the wrapper proceeds), anything else closes without writing (the wrapper
// sees EOF and exits). The write-then-close ordering is what makes a partial
// release impossible: a wrapper reads either the byte or EOF, never both.
func (h *handshake) release(pass bool) {
	h.once.Do(func() {
		if pass {
			if _, err := h.pw.WriteString("G"); err == nil {
				h.wroteG = true
			}
		}
		h.pw.Close()
	})
}

// released reports whether the handshake ended with a pass, for the audit
// trail's worker-state bookkeeping.
func (h *handshake) passed() bool { return h.wroteG }
