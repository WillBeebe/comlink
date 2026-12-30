package mcpclient

import (
	"context"
	"errors"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type errOnCloseBody struct {
	readStarted chan struct{}
	startOnce   sync.Once
	closed      chan struct{}
	closeOnce   sync.Once
	err         error
}

func newErrOnCloseBody(err error) *errOnCloseBody {
	return &errOnCloseBody{
		readStarted: make(chan struct{}),
		closed:      make(chan struct{}),
		err:         err,
	}
}

func (b *errOnCloseBody) Read([]byte) (int, error) {
	b.startOnce.Do(func() { close(b.readStarted) })
	<-b.closed
	return 0, b.err
}

func (b *errOnCloseBody) Close() error {
	b.closeOnce.Do(func() { close(b.closed) })
	return nil
}

func TestPOSTSSEMidStreamFailAndCloseReturnSessionError(t *testing.T) {
	customErr := errors.New("keepalive lost")
	cases := []struct {
		name        string
		failErr     error // nil means graceful Close()
		wantErr     error
		wantDeletes int32
		wantWaitNil bool
	}{
		{"fail_session_missing", ErrSessionMissing, ErrSessionMissing, 0, false},
		{"fail_custom_error", customErr, customErr, 1, false},
		{"graceful_close", nil, ErrSessionClosed, 1, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := newErrOnCloseBody(io.ErrClosedPipe)
			var step, toolPosts, deletes atomic.Int32
			client := &http.Client{Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
				switch r.Method {
				case http.MethodGet:
					return &http.Response{StatusCode: http.StatusMethodNotAllowed, Header: http.Header{}, Body: http.NoBody}, nil
				case http.MethodDelete:
					deletes.Add(1)
					return &http.Response{StatusCode: http.StatusNoContent, Header: http.Header{}, Body: http.NoBody}, nil
				case http.MethodPost:
					switch step.Add(1) {
					case 1:
						return jsonHTTPResponse(200, "sse-mid-1", `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18"}}`), nil
					case 2:
						return &http.Response{StatusCode: http.StatusAccepted, Header: http.Header{}, Body: http.NoBody}, nil
					default:
						toolPosts.Add(1)
						return &http.Response{
							StatusCode: http.StatusOK,
							Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
							Body:       body,
						}, nil
					}
				}
				return nil, errors.New("unexpected")
			})}

			sess, err := Connect(context.Background(), Config{
				Endpoint:   "https://example.invalid/mcp",
				HTTPClient: client,
				ClientInfo: ClientInfo{Name: "comlink-handset", Version: "0.1.0"},
			})
			if err != nil {
				t.Fatalf("Connect: %v", err)
			}

			errCh := make(chan error, 1)
			go func() {
				_, callErr := sess.CallTool(context.Background(), "say", map[string]any{"msg": "hi"})
				errCh <- callErr
			}()

			select {
			case <-body.readStarted:
			case <-time.After(2 * time.Second):
				_ = sess.Close()
				t.Fatal("POST SSE stream did not start reading")
			}

			if tc.failErr != nil {
				sess.fail(tc.failErr)
			} else if err := sess.Close(); err != nil {
				t.Fatalf("Close: %v", err)
			}

			select {
			case got := <-errCh:
				if !errors.Is(got, tc.wantErr) {
					t.Fatalf("CallTool err = %v, want errors.Is(_, %v)", got, tc.wantErr)
				}
				if errors.Is(got, context.Canceled) {
					t.Fatalf("CallTool unexpectedly returned context.Canceled: %v", got)
				}
			case <-time.After(2 * time.Second):
				_ = sess.Close()
				t.Fatal("CallTool did not unblock after mid-stream termination")
			}

			if err := sess.Close(); err != nil {
				t.Fatalf("final Close: %v", err)
			}
			if tc.wantWaitNil {
				if werr := sess.Wait(); werr != nil {
					t.Fatalf("Wait() = %v, want nil", werr)
				}
			} else if werr := sess.Wait(); !errors.Is(werr, tc.wantErr) {
				t.Fatalf("Wait() = %v, want %v", werr, tc.wantErr)
			}
			if toolPosts.Load() != 1 {
				t.Fatalf("tools/call POST count = %d, want 1", toolPosts.Load())
			}
			if deletes.Load() != tc.wantDeletes {
				t.Fatalf("DELETE count = %d, want %d", deletes.Load(), tc.wantDeletes)
			}
		})
	}
}
