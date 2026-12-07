package gitproof

import (
	"bytes"
	"errors"
)

var errOutputLimit = errors.New("output limit exceeded")

// limitedBuffer retains at most limit bytes and remembers when the cap was
// crossed. It intentionally does not embed bytes.Buffer: the promoted
// ReadFrom method would let io.Copy bypass Write and its cap.
type limitedBuffer struct {
	buf      bytes.Buffer
	limit    int64
	exceeded bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if int64(len(p))+int64(b.buf.Len()) > b.limit {
		b.exceeded = true
		return 0, errOutputLimit
	}
	return b.buf.Write(p)
}

func (b *limitedBuffer) String() string { return b.buf.String() }
func (b *limitedBuffer) Bytes() []byte  { return b.buf.Bytes() }
