package handsetmcp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/WillBeebe/comlink/delivery"
	"github.com/WillBeebe/comlink/handset"
	"github.com/WillBeebe/nexum/v3/circuit"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestServeRegisterEchoesMaxCalls(t *testing.T) {
	for _, wantCalls := range []int{16, 128} {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)

		// Minimal mock remote exchange accepting SetLoggingLevel and register.
		remoteSrv := mcp.NewServer(&mcp.Implementation{Name: "mock-exchange", Version: "1"}, &mcp.ServerOptions{
			Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
			Capabilities: &mcp.ServerCapabilities{Logging: &mcp.LoggingCapabilities{}},
		})
		var remoteMaxCalls atomic.Int32
		mcp.AddTool(remoteSrv, &mcp.Tool{Name: "register", Description: "mock register"}, func(_ context.Context, _ *mcp.CallToolRequest, in struct {
			Credential any `json:"credential,omitempty"`
			Proof      any `json:"proof,omitempty"`
			MaxCalls   int `json:"max_calls,omitempty"`
		}) (*mcp.CallToolResult, any, error) {
			remoteMaxCalls.Store(int32(in.MaxCalls))
			return nil, map[string]any{"ok": true}, nil
		})
		httpSrv := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return remoteSrv }, &mcp.StreamableHTTPOptions{JSONResponse: true}))

		mother, _ := circuit.NewIdentity()
		mpub, _ := mother.Public()
		roots := map[string]string{"mother00": base64.StdEncoding.EncodeToString(mpub.Signing)}
		id, _ := circuit.NewIdentity()
		pub, _ := id.Public()
		number := "mother00" + strings.Repeat("a", 120)
		cred, err := circuit.Mint(mother, number, pub)
		if err != nil {
			httpSrv.Close()
			cancel()
			t.Fatal(err)
		}
		cfg := handset.Config{Identity: id, Credential: cred, Roots: roots}

		ct, st := mcp.NewInMemoryTransports()
		serveErr := make(chan error, 1)
		go func(mc int) {
			serveErr <- serveProviderWithOptions(ctx, func(context.Context) (handset.Config, string, error) {
				return cfg, "test-token", nil
			}, httpSrv.URL+"/mcp", "", st, nil, mc)
		}(wantCalls)

		client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "1"}, &mcp.ClientOptions{
			Capabilities: &mcp.ClientCapabilities{
				Experimental: map[string]any{
					handset.EventCapability: map[string]int{"version": handset.EventVersion},
					delivery.Capability:     map[string]int{"version": delivery.Version},
				},
			},
		})
		cs, err := client.Connect(ctx, ct, nil)
		if err != nil {
			httpSrv.Close()
			cancel()
			t.Fatal(err)
		}

		res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "register", Arguments: map[string]any{}})
		if err != nil {
			cs.Close()
			httpSrv.Close()
			cancel()
			t.Fatal(err)
		}
		if res.IsError {
			rawErr, _ := json.Marshal(res.Content)
			cs.Close()
			httpSrv.Close()
			cancel()
			t.Fatalf("register returned error: %s", rawErr)
		}
		raw, _ := json.Marshal(res.StructuredContent)
		var out struct {
			Number   string `json:"number"`
			MaxCalls int    `json:"max_calls"`
		}
		if err := json.Unmarshal(raw, &out); err != nil {
			cs.Close()
			httpSrv.Close()
			cancel()
			t.Fatalf("unmarshal register output %s: %v", raw, err)
		}
		if out.Number != number {
			cs.Close()
			httpSrv.Close()
			cancel()
			t.Fatalf("got number %q want %q", out.Number, number)
		}
		if out.MaxCalls != wantCalls {
			cs.Close()
			httpSrv.Close()
			cancel()
			t.Fatalf("got max_calls %d want %d (raw=%s)", out.MaxCalls, wantCalls, raw)
		}
		if got := remoteMaxCalls.Load(); got != int32(wantCalls) {
			cs.Close()
			httpSrv.Close()
			cancel()
			t.Fatalf("remote register received max_calls=%d want %d", got, wantCalls)
		}
		_ = cs.Close()
		cancel()
		<-serveErr
		httpSrv.Close()
	}
}
