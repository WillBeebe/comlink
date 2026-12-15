package handset

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/WillBeebe/comlink/internal/admission"
	"github.com/WillBeebe/nexum/v3/circuit"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type timeoutNetErr struct{}

func (timeoutNetErr) Error() string   { return "i/o timeout" }
func (timeoutNetErr) Timeout() bool   { return true }
func (timeoutNetErr) Temporary() bool { return true }

func mintTestConfig(t *testing.T, suffix string) (Config, map[string]string) {
	t.Helper()
	mother, err := circuit.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	mpub, err := mother.Public()
	if err != nil {
		t.Fatal(err)
	}
	roots := map[string]string{"mother00": base64.StdEncoding.EncodeToString(mpub.Signing)}
	id, err := circuit.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := id.Public()
	if err != nil {
		t.Fatal(err)
	}
	num := "mother00" + strings.Repeat(suffix, 120)
	cred, err := circuit.Mint(mother, num, pub)
	if err != nil {
		t.Fatal(err)
	}
	return Config{Identity: id, Credential: cred, Roots: roots}, roots
}

func TestHandsetErrorClassification(t *testing.T) {
	cases := []struct {
		name      string
		err       *HandsetError
		wantCode  ErrorCode
		retryable bool
		wantIs    error
	}{
		{"unreachable", classifyHTTPOrNet(0, errors.New("dial tcp: connection refused"), "connect", ""), CodeUnreachable, true, nil},
		{"deadline", classifyHTTPOrNet(0, context.DeadlineExceeded, "connect", ""), CodeTimeout, true, context.DeadlineExceeded},
		{"net_timeout", classifyHTTPOrNet(0, timeoutNetErr{}, "enroll", ""), CodeTimeout, true, nil},
		{"canceled", classifyHTTPOrNet(0, context.Canceled, "connect", ""), CodeUnreachable, false, context.Canceled},
		{"401", classifyHTTPOrNet(http.StatusUnauthorized, errors.New("unauthorized"), "connect", ""), CodeUnauthorized, false, nil},
		{"403", classifyHTTPOrNet(http.StatusForbidden, errors.New("forbidden"), "connect", ""), CodeForbidden, false, nil},
		{"403_revoked", classifyHTTPOrNet(http.StatusForbidden, errors.New("credential revoked"), "connect", ""), CodeRevoked, false, nil},
		{"429", classifyHTTPOrNet(http.StatusTooManyRequests, errors.New("too many"), "enroll", ""), CodeRateLimited, true, nil},
		{"503", classifyHTTPOrNet(http.StatusServiceUnavailable, errors.New("unavailable"), "connect", ""), CodeUnavailable, true, nil},
		{"denied_unwrap", classifyHTTPOrNet(http.StatusUnauthorized, admission.ErrDenied, "enroll", ""), CodeUnauthorized, false, admission.ErrDenied},
		{"already_registered", classifyRegisterRPCError(http.StatusOK, errors.New("already registered")), CodeLiveHandsetConflict, true, nil},
		{"bad_proof", classifyRegisterRPCError(http.StatusOK, errors.New("registration proof or Mother admission failed")), CodeUnauthorized, false, nil},
		{"bad_max_calls", classifyRegisterRPCError(http.StatusOK, errors.New("max_calls must be between 1 and 128")), CodeInvalidRequest, false, nil},
		{"exchange_unavail_200", classifyRegisterRPCError(http.StatusOK, errors.New("exchange unavailable")), CodeUnavailable, true, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.err.Code != tc.wantCode || tc.err.Retryable != tc.retryable {
				t.Fatalf("got code=%q retryable=%v, want code=%q retryable=%v (msg=%q)",
					tc.err.Code, tc.err.Retryable, tc.wantCode, tc.retryable, tc.err.Message)
			}
			if tc.wantIs != nil && !errors.Is(tc.err, tc.wantIs) {
				t.Fatalf("errors.Is(%v, %v) = false", tc.err, tc.wantIs)
			}
		})
	}
	sanitized := newHandsetError(CodeUnreachable, true, 0, "enroll", "line1\nline2\t\x00"+strings.Repeat("x", 300), nil)
	if strings.ContainsAny(sanitized.Message, "\n\t\x00") || len(sanitized.Message) > 160 {
		t.Fatalf("message not bounded/sanitized: len=%d msg=%q", len(sanitized.Message), sanitized.Message)
	}
}

func TestLeaseProfileConflictStructuredError(t *testing.T) {
	prof := filepath.Join(t.TempDir(), "handset.json")
	release, err := leaseProfile(prof)
	if err != nil {
		t.Fatalf("first leaseProfile: %v", err)
	}
	defer release()

	if _, err := leaseProfile(prof); err == nil {
		t.Fatal("expected second leaseProfile to fail")
	} else {
		var he *HandsetError
		if !errors.As(err, &he) {
			t.Fatalf("expected *HandsetError, got %T: %v", err, err)
		}
		if he.Code != CodeLiveHandsetConflict || !he.Retryable || he.Phase != "lock" {
			t.Fatalf("unexpected HandsetError: %+v", he)
		}
		if !strings.Contains(strings.ToLower(err.Error()), "already has a live handset") {
			t.Fatalf("legacy text lost: %q", err.Error())
		}
	}
}

func TestEnrollmentOperationClassifiesConnectAndMidCallErrors(t *testing.T) {
	cfg, _ := mintTestConfig(t, "e")

	// 1. Unreachable closed port -> CodeUnreachable with legacy message.
	closedSrv := httptest.NewServer(http.NotFoundHandler())
	closedURL := closedSrv.URL
	closedSrv.Close()
	_, err := EnrollmentOperation(context.Background(), cfg, closedURL+"/mcp", "", "enroll", "", nil)
	var he *HandsetError
	if !errors.As(err, &he) || he.Code != CodeUnreachable || !he.Retryable || he.Message != "enrollment connection failed" {
		t.Fatalf("closed port got err=%v he=%+v", err, he)
	}

	// 2. HTTP status codes on /enroll/mcp initialize.
	for _, tc := range []struct {
		status int
		code   ErrorCode
		retry  bool
	}{
		{http.StatusUnauthorized, CodeUnauthorized, false},
		{http.StatusForbidden, CodeForbidden, false},
		{http.StatusTooManyRequests, CodeRateLimited, true},
		{http.StatusServiceUnavailable, CodeUnavailable, true},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "status", tc.status)
		}))
		_, err := EnrollmentOperation(context.Background(), cfg, srv.URL+"/mcp", "", "enroll", "", nil)
		srv.Close()
		var got *HandsetError
		if !errors.As(err, &got) || got.Code != tc.code || got.Retryable != tc.retry || got.HTTPStatus != tc.status {
			t.Fatalf("status %d: got err=%v he=%+v want code=%q retry=%v", tc.status, err, got, tc.code, tc.retry)
		}
	}

	// 3. Mid-call TCP drop during identity.challenge must NOT collapse to admission.ErrDenied.
	var postCount atomic.Int32
	enrollSrv := mcp.NewServer(&mcp.Implementation{Name: "test-enroll", Version: "1"}, &mcp.ServerOptions{
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	mcp.AddTool(enrollSrv, &mcp.Tool{Name: "identity.challenge", Description: "deny"}, func(context.Context, *mcp.CallToolRequest, map[string]any) (*mcp.CallToolResult, any, error) {
		return nil, nil, admission.ErrDenied
	})
	base := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return enrollSrv }, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true})
	var dropChallenge atomic.Bool
	dropChallenge.Store(true)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && dropChallenge.Load() {
			body, _ := io.ReadAll(r.Body)
			r.Body = io.NopCloser(strings.NewReader(string(body)))
			if strings.Contains(string(body), "identity.challenge") {
				postCount.Add(1)
				if hj, ok := w.(http.Hijacker); ok {
					if conn, _, e := hj.Hijack(); e == nil {
						_ = conn.Close()
						return
					}
				}
			}
		}
		base.ServeHTTP(w, r)
	}))
	defer srv.Close()

	_, err = EnrollmentOperation(context.Background(), cfg, srv.URL+"/mcp", "", "enroll", "", nil)
	if !errors.As(err, &he) || he.Code == CodeUnauthorized || errors.Is(err, admission.ErrDenied) || !he.Retryable {
		t.Fatalf("mid-call TCP drop misclassified as auth denial: err=%v he=%+v (drops=%d)", err, he, postCount.Load())
	}

	// 4. Explicit tool IsError denial preserves admission.ErrDenied unwrap and CodeUnauthorized.
	dropChallenge.Store(false)
	_, err = EnrollmentOperation(context.Background(), cfg, srv.URL+"/mcp", "", "enroll", "", nil)
	if !errors.As(err, &he) || he.Code != CodeUnauthorized || he.Retryable || !errors.Is(err, admission.ErrDenied) {
		t.Fatalf("tool denial misclassified: err=%v he=%+v", err, he)
	}
}

func TestMCPRegisterStructuredErrorAndReconnectAfterDrop(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	cfg, _ := mintTestConfig(t, "r")
	dir := t.TempDir()
	profPath := filepath.Join(dir, "handset.json")
	rawCfg, _ := json.Marshal(cfg)
	if err := os.WriteFile(profPath, rawCfg, 0600); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var regCalls atomic.Int32
	var rejectNext atomic.Bool
	var sseCount atomic.Int32
	var dropFirstSSE atomic.Bool
	var expireSession atomic.Bool
	var activeSrv *mcp.Server
	var activeHandler http.Handler

	resetExchange := func() {
		srv := mcp.NewServer(&mcp.Implementation{Name: "mock-ex", Version: "1"}, &mcp.ServerOptions{
			Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
			Capabilities: &mcp.ServerCapabilities{Logging: &mcp.LoggingCapabilities{}},
		})
		mcp.AddTool(srv, &mcp.Tool{Name: "register", Description: "mock register"}, func(_ context.Context, _ *mcp.CallToolRequest, _ map[string]any) (*mcp.CallToolResult, any, error) {
			if rejectNext.CompareAndSwap(true, false) {
				return nil, nil, errors.New("already registered")
			}
			regCalls.Add(1)
			return nil, map[string]any{"ok": true}, nil
		})
		mu.Lock()
		activeSrv = srv
		activeHandler = mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, &mcp.StreamableHTTPOptions{JSONResponse: true})
		mu.Unlock()
	}
	resetExchange()

	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if expireSession.Load() && r.Header.Get("Mcp-Session-Id") != "" {
			http.Error(w, "session missing", http.StatusNotFound)
			return
		}
		if r.Method == http.MethodGet && dropFirstSSE.Load() && sseCount.Add(1) == 1 {
			if hj, ok := w.(http.Hijacker); ok {
				if conn, _, e := hj.Hijack(); e == nil {
					_ = conn.Close()
					return
				}
			}
		}
		mu.Lock()
		h := activeHandler
		mu.Unlock()
		h.ServeHTTP(w, r)
	}))
	defer httpSrv.Close()
	defer httpSrv.CloseClientConnections()

	ct, st := mcp.NewInMemoryTransports()
	go func() {
		_ = serveProviderWithOptions(ctx, func(context.Context) (Config, string, error) {
			return cfg, "tok-r", nil
		}, httpSrv.URL+"/mcp", "", st, nil, 4, profPath)
	}()

	events := make(chan LiveEvent, 64)
	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, &mcp.ClientOptions{
		Capabilities: RuntimeCapabilities(),
	})
	cs, err := client.Connect(ctx, liveTestTransport{Transport: ct, events: events}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()

	// 1. Validation error includes both legacy text and structured HandsetError.
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "register", Arguments: map[string]any{"max_calls": 999}})
	if err != nil || !res.IsError {
		t.Fatalf("expected tool error for bad max_calls: res=%+v err=%v", res, err)
	}
	var he HandsetError
	rawSC, _ := json.Marshal(res.StructuredContent)
	if err := json.Unmarshal(rawSC, &he); err != nil || he.Code != CodeInvalidRequest || he.Retryable || firstToolText(res) == "" {
		t.Fatalf("unexpected structured validation error: text=%q sc=%s", firstToolText(res), rawSC)
	}

	// 2. Remote "already registered" returns live_handset_conflict.
	rejectNext.Store(true)
	res, err = cs.CallTool(ctx, &mcp.CallToolParams{Name: "register", Arguments: map[string]any{}})
	if err != nil || !res.IsError {
		t.Fatalf("expected tool error for already registered: res=%+v err=%v", res, err)
	}
	rawSC, _ = json.Marshal(res.StructuredContent)
	he = HandsetError{}
	if err := json.Unmarshal(rawSC, &he); err != nil || he.Code != CodeLiveHandsetConflict || !he.Retryable || !strings.Contains(firstToolText(res), "already registered") {
		t.Fatalf("unexpected conflict error: text=%q sc=%s", firstToolText(res), rawSC)
	}
	// A failed register handshake must not emit a spurious disconnected event.
	select {
	case ev := <-events:
		t.Fatalf("unexpected event after failed register handshake: %+v", ev)
	case <-time.After(150 * time.Millisecond):
	}

	// 3. Initial SSE blip reconnects and register succeeds cleanly.
	dropFirstSSE.Store(true)
	res, err = cs.CallTool(ctx, &mcp.CallToolParams{Name: "register", Arguments: map[string]any{}})
	if err != nil || res.IsError {
		t.Fatalf("register failed: res=%+v err=%v text=%q", res, err, firstToolText(res))
	}
	dropFirstSSE.Store(false)

	// 4. Drop upstream session completely -> observe disconnected event once -> re-register on same stdio session.
	expireSession.Store(true)
	mu.Lock()
	srvToClose := activeSrv
	mu.Unlock()
	for s := range srvToClose.Sessions() {
		_ = s.Close()
	}

	select {
	case ev := <-events:
		if ev.Type != "disconnected" {
			t.Fatalf("expected disconnected event, got %+v", ev)
		}
	case <-time.After(8 * time.Second):
		t.Fatal("timed out waiting for disconnected event after session drop")
	}

	resetExchange()
	expireSession.Store(false)

	// Concurrent re-register calls serialize cleanly via regMu and produce 1 fresh upstream register.
	before := regCalls.Load()
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, e := cs.CallTool(ctx, &mcp.CallToolParams{Name: "register", Arguments: map[string]any{}})
			if e != nil {
				errs <- e
				return
			}
			if r.IsError {
				errs <- errors.New(firstToolText(r))
			}
		}()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatalf("concurrent re-register failed: %v", e)
	}
	if got := regCalls.Load() - before; got != 1 {
		t.Fatalf("expected 1 fresh upstream register across concurrent calls, got %d", got)
	}
}
