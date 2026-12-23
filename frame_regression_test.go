package http2

import (
	"errors"
	"testing"
)

// TestWriteErrorWithoutStream covers the paths where there is no stream to
// report against. Each of these used to dereference a nil *Stream.
func TestWriteErrorWithoutStream(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{name: "not a protocol error", err: errors.New("something else")},
		{name: "stream error", err: NewResetStreamError(ProtocolError, "no stream")},
		{name: "connection error", err: NewGoAwayError(ProtocolError, "no stream")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sc := &serverConn{
				writer: make(chan *FrameHeader, 4),
				logger: discardLogger{},
			}

			sc.writeError(nil, tc.err)

			select {
			case fr := <-sc.writer:
				if _, ok := fr.Body().(*GoAway); !ok {
					t.Errorf("queued a %s, want a GOAWAY when there is no stream", fr.Type())
				}

				ReleaseFrameHeader(fr)
			default:
				t.Error("nothing was queued")
			}
		})
	}
}
