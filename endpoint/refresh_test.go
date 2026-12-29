package endpoint

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestAuthTransportDynamicTokenRotation(t *testing.T) {
	store := newTokenStore("initial-token")
	var seen atomic.Value
	tr := authTransport{
		base: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			seen.Store(r.Header.Get("Authorization"))
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(""))}, nil
		}),
		token: store,
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for _, tok := range []string{"tok-1", "tok-2", "tok-3", "final-token"} {
			v := tok
			store.Store(&v)
			time.Sleep(time.Millisecond)
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://example.invalid/mcp", nil)
			resp, err := tr.RoundTrip(req)
			if err != nil {
				t.Errorf("RoundTrip failed: %v", err)
				return
			}
			_ = resp.Body.Close()
		}
	}()
	wg.Wait()
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://example.invalid/mcp", nil)
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if got := seen.Load().(string); got != "Bearer final-token" {
		t.Fatalf("got %q want %q", got, "Bearer final-token")
	}
}

func TestRunTokenRefreshRetriesRotatesAndStopsOnClose(t *testing.T) {
	p := &Phone{done: make(chan struct{})}
	store := newTokenStore("tok-0")
	var attempts atomic.Int32
	rotated := make(chan struct{}, 1)

	done := make(chan struct{})
	go func() {
		defer close(done)
		p.runTokenRefresh(store, time.Now().Add(40*time.Millisecond), func(context.Context) (string, time.Time, error) {
			n := attempts.Add(1)
			if n == 1 {
				return "", time.Time{}, errors.New("transient error")
			}
			select {
			case rotated <- struct{}{}:
			default:
			}
			return "tok-rotated", time.Now().Add(10 * time.Minute), nil
		})
	}()

	select {
	case <-rotated:
	case <-time.After(3 * time.Second):
		close(p.done)
		t.Fatalf("token did not rotate after transient failure (attempts=%d)", attempts.Load())
	}
	deadline := time.Now().Add(time.Second)
	for *store.Load() != "tok-rotated" && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := *store.Load(); got != "tok-rotated" {
		close(p.done)
		t.Fatalf("got token %q want tok-rotated", got)
	}
	close(p.done)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("runTokenRefresh did not stop when p.done closed")
	}
}
