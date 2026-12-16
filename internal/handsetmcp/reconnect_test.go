package handsetmcp

import (
	"context"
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

	"github.com/WillBeebe/comlink/handset"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func firstToolText(r *mcp.CallToolResult) string {
	if r == nil {
		return ""
	}
	for _, c := range r.Content {
		if tc, ok := c.(*mcp.TextContent); ok && tc.Text != "" {
			return tc.Text
		}
	}
	return ""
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
		_ = serveProviderWithOptions(ctx, func(context.Context) (handset.Config, string, error) {
			return cfg, "tok-r", nil
		}, httpSrv.URL+"/mcp", "", st, nil, 4, profPath)
	}()

	events := make(chan handset.LiveEvent, 64)
	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, &mcp.ClientOptions{
		Capabilities: handset.RuntimeCapabilities(),
	})
	cs, err := client.Connect(ctx, NewLiveTestTransportForTest(ct, events), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()

	// 1. Validation error includes both legacy text and structured HandsetError.
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "register", Arguments: map[string]any{"max_calls": 999}})
	if err != nil || !res.IsError {
		t.Fatalf("expected tool error for bad max_calls: res=%+v err=%v", res, err)
	}
	var he handset.HandsetError
	rawSC, _ := json.Marshal(res.StructuredContent)
	if err := json.Unmarshal(rawSC, &he); err != nil || he.Code != handset.CodeInvalidRequest || he.Retryable || firstToolText(res) == "" {
		t.Fatalf("unexpected structured validation error: text=%q sc=%s", firstToolText(res), rawSC)
	}

	// 2. Remote "already registered" returns live_handset_conflict.
	rejectNext.Store(true)
	res, err = cs.CallTool(ctx, &mcp.CallToolParams{Name: "register", Arguments: map[string]any{}})
	if err != nil || !res.IsError {
		t.Fatalf("expected tool error for already registered: res=%+v err=%v", res, err)
	}
	rawSC, _ = json.Marshal(res.StructuredContent)
	he = handset.HandsetError{}
	if err := json.Unmarshal(rawSC, &he); err != nil || he.Code != handset.CodeLiveHandsetConflict || !he.Retryable || !strings.Contains(firstToolText(res), "already registered") {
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
