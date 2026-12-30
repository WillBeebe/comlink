package mcpclient

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"iter"
	"strings"
)

type sseEvent struct {
	Name  string
	ID    string
	Data  []byte
	Retry string
}

func (e sseEvent) empty() bool {
	return e.Name == "" && e.ID == "" && len(e.Data) == 0 && e.Retry == ""
}

var errMalformedEvent = errors.New("malformed event")

// scanSSE parses server-sent events from r matching go-sdk v1.4.1's event
// framing: comments starting with ':' are ignored, consecutive data fields are
// joined with '\n', unknown fields are ignored, lines without ':' fail with
// errMalformedEvent, and blank lines (or EOF) dispatch accumulated events.
func scanSSE(r io.Reader) iter.Seq2[sseEvent, error] {
	reader := bufio.NewReader(r)
	var (
		eventKey = []byte("event")
		idKey    = []byte("id")
		dataKey  = []byte("data")
		retryKey = []byte("retry")
	)

	return func(yield func(sseEvent, error) bool) {
		var (
			evt     sseEvent
			dataBuf *bytes.Buffer
		)
		yieldEvent := func() bool {
			if dataBuf != nil {
				evt.Data = dataBuf.Bytes()
				dataBuf = nil
			}
			if evt.empty() {
				return true
			}
			if !yield(evt, nil) {
				return false
			}
			evt = sseEvent{}
			return true
		}

		for {
			line, err := reader.ReadBytes('\n')
			if err != nil && !errors.Is(err, io.EOF) {
				yield(sseEvent{}, fmt.Errorf("error reading event: %w", err))
				return
			}
			line = bytes.TrimRight(line, "\r\n")
			isEOF := errors.Is(err, io.EOF)

			if len(line) == 0 {
				if !yieldEvent() {
					return
				}
				if isEOF {
					return
				}
				continue
			}

			before, after, found := bytes.Cut(line, []byte{':'})
			if !found {
				yield(sseEvent{}, fmt.Errorf("%w: malformed line in SSE stream: %q", errMalformedEvent, string(line)))
				return
			}
			switch {
			case bytes.Equal(before, eventKey):
				evt.Name = strings.TrimSpace(string(after))
			case bytes.Equal(before, idKey):
				evt.ID = strings.TrimSpace(string(after))
			case bytes.Equal(before, retryKey):
				evt.Retry = strings.TrimSpace(string(after))
			case bytes.Equal(before, dataKey):
				data := bytes.TrimSpace(after)
				if dataBuf == nil {
					dataBuf = new(bytes.Buffer)
				} else {
					dataBuf.WriteByte('\n')
				}
				dataBuf.Write(data)
			}

			if isEOF {
				yieldEvent()
				return
			}
		}
	}
}
