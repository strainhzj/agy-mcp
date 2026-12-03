package supervisor

import (
	"bytes"
	"strings"
	"testing"
)

// TestCappedWriterCapsAtLimit pins the protected-job output bound: 64 MiB per
// stream, with the truncation notice appended once so a reader can tell a cap
// apart from a short answer. A flooding worker must not be able to grow the
// control plane's disk past this, and the notice is what the §5.D truncation
// drill greps for.
func TestCappedWriterCapsAtLimit(t *testing.T) {
	var buf bytes.Buffer
	w := &cappedWriter{w: &buf, remaining: protectedOutputCap}
	payload := []byte{'x'}
	// Write well past the cap in chunks, like a flooding stream drain would.
	total := protectedOutputCap*3/2 + 4096
	for written := 0; written < total; written += len(payload) {
		if _, err := w.Write(payload); err != nil {
			t.Fatalf("write at %d: %v", written, err)
		}
	}
	got := buf.Bytes()
	if int64(len(got)) != protectedOutputCap+int64(len(truncationNotice)) {
		t.Fatalf("capped size = %d, want %d (cap) + %d (notice)", len(got), protectedOutputCap, len(truncationNotice))
	}
	if !strings.Contains(buf.String(), "[agy-mcp: output capped at 64 MiB") {
		t.Fatal("truncation notice missing from the capped stream")
	}
	if strings.HasSuffix(buf.String(), truncationNotice+"\nextra") {
		t.Fatal("post-notice write leaked past the cap")
	}
}
