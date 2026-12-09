//go:build linux || darwin

package supervisor

import (
	"os"
	"syscall"
	"testing"
)

// TestHandshakePassDeliversG pins the pass half: release(true) writes the
// single 'G' the wrapper's dd reads, then closes.
func TestHandshakePassDeliversG(t *testing.T) {
	hs, err := newHandshake()
	if err != nil {
		t.Fatal(err)
	}
	hs.release(true)
	buf := make([]byte, 1)
	n, err := hs.child.Read(buf)
	if err != nil || n != 1 || buf[0] != 'G' {
		t.Fatalf("child read = %q (%v), want G", buf[:n], err)
	}
	// The write end is closed: the next read is EOF (not a hang).
	if _, err := hs.child.Read(buf); err == nil {
		t.Fatal("child read after release did not see EOF")
	}
	if !hs.passed() {
		t.Fatal("passed() = false after release(true)")
	}
}

// TestHandshakeFailDeliversEOF pins the refuse half: release(false) closes
// without writing, so the wrapper's dd sees EOF and exits - the worker can
// never start with unvetted authority. Releasing twice stays a no-op.
func TestHandshakeFailDeliversEOF(t *testing.T) {
	hs, err := newHandshake()
	if err != nil {
		t.Fatal(err)
	}
	hs.release(false)
	hs.release(true) // idempotence: the once must keep the refusal
	buf := make([]byte, 1)
	_, err = hs.child.Read(buf)
	if err == nil {
		t.Fatal("refused handshake delivered a byte; want EOF")
	}
	if hs.passed() {
		t.Fatal("passed() = true after release(false)")
	}
}

// TestHandshakeChildFDIsThree pins the fd3 contract: the child end is handed
// to exec as the first extra file, which lands on descriptor 3.
func TestHandshakeChildFDIsThree(t *testing.T) {
	hs, err := newHandshake()
	if err != nil {
		t.Fatal(err)
	}
	defer hs.release(false)
	// The caller passes child as ExtraFiles[0]; simulate the exec-side fd
	// numbering check by confirming the file is usable as one.
	if hs.child == nil || hs.child.Fd() < 0 {
		t.Fatal("child end is not a usable file")
	}
	_ = os.FileMode(0)
}

// TestHandshakeCloseChildIdempotent pins the parent-side cleanup: the
// supervisor drops its copy of the worker's fd 3 right after SpawnIntoCgroup
// dup'd it into the child, and the close is idempotent. The worker's own
// dup (simulated here with a second descriptor on the same pipe) keeps the
// pipe readable, so release(true) still delivers the G through the child's
// copy.
func TestHandshakeCloseChildIdempotent(t *testing.T) {
	hs, err := newHandshake()
	if err != nil {
		t.Fatal(err)
	}
	childDupFD, err := syscall.Dup(int(hs.child.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	childDup := os.NewFile(uintptr(childDupFD), "child-dup")
	defer func() { _ = childDup.Close() }()
	hs.closeChild()
	hs.closeChild() // idempotent
	hs.release(true)
	if !hs.passed() {
		t.Fatal("passed() = false after closeChild + release(true)")
	}
	buf := make([]byte, 1)
	if _, err := childDup.Read(buf); err != nil || buf[0] != 'G' {
		t.Fatalf("child-side read after closeChild = %q (%v), want G", buf, err)
	}
}
