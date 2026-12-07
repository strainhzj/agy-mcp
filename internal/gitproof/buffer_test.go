package gitproof

import (
	"io"
	"strings"
	"testing"
)

// TestLimitedBufferReaderFromCannotBypassCap pins the flood gate: io.Copy may
// choose ReaderFrom, so the wrapper must not expose bytes.Buffer's unbounded
// ReadFrom through embedding.
func TestLimitedBufferReaderFromCannotBypassCap(t *testing.T) {
	var b limitedBuffer
	b.limit = 4
	_, err := io.Copy(&b, strings.NewReader("123456"))
	if err == nil || !b.exceeded || b.String() != "" {
		t.Fatalf("flood crossed cap: err=%v exceeded=%v retained=%q", err, b.exceeded, b.String())
	}
}
