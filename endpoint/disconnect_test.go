package endpoint

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestRemoteDeleteHasBoundedDeadlineWithoutLimitingSSE(t *testing.T) {
	for _, method := range []string{http.MethodDelete, http.MethodGet} {
		t.Run(method, func(t *testing.T) {
			transport := authTransport{base: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				deadline, bounded := r.Context().Deadline()
				if method == http.MethodDelete {
					if !bounded || time.Until(deadline) > 5*time.Second {
						t.Fatal("remote DELETE can block local shutdown indefinitely")
					}
				} else if bounded {
					t.Fatal("long-lived SSE was given a request deadline")
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(""))}, nil
			})}
			req, err := http.NewRequestWithContext(context.Background(), method, "https://example.invalid/mcp", nil)
			if err != nil {
				t.Fatal(err)
			}
			response, err := transport.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = response.Body.Close()
		})
	}
}

func TestDisconnectCallbackCanReenterAfterStateIsCleared(t *testing.T) {
	r := newReceiveRig(t)
	p := r.caller
	live := p.calls[r.state.ID]
	live.Key = []byte("transient key")
	key := live.Key
	var events []string
	p.notify = func(e Event) {
		if p.Connected() || len(p.calls) != 0 || live.Private != nil {
			t.Error("disconnect notified before releasing local call state")
		}
		p.disconnected()
		events = append(events, e.Type)
	}
	done := make(chan struct{})
	go func() { p.disconnected(); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("disconnect callback deadlocked on the once guard")
	}
	if strings.Join(events, ",") != "closed,disconnected" {
		t.Fatal("disconnect was not delivered exactly once after closed")
	}
	for _, b := range key {
		if b != 0 {
			t.Fatal("disconnect retained the derived key")
		}
	}
}
