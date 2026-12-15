package handsetmcp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/WillBeebe/comlink/handset"
	"github.com/WillBeebe/comlink/internal/handsettest"
	"github.com/WillBeebe/nexum/v3/circuit"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestServeProviderWithAuthMTLS(t *testing.T) {
	dir := t.TempDir()
	bundle := handsettest.GenerateMTLSBundle(t, dir)

	// Invalid auth must fail ServePairedWithAuth and ServePairedWithHeightAndAuth immediately before stdio.
	if err := ServePairedWithAuth(context.Background(), filepath.Join(dir, "handset.json"), filepath.Join(dir, "roots.json"), "https://127.0.0.1/mcp", bundle.CAFile, 1, nil, handset.TransportAuth{ClientCert: bundle.ClientCertFile}); err == nil {
		t.Fatal("expected ServePairedWithAuth to fail on unpaired client cert")
	}
	if err := ServePairedWithHeightAndAuth(context.Background(), filepath.Join(dir, "handset.json"), filepath.Join(dir, "roots.json"), "https://127.0.0.1/mcp", bundle.CAFile, 1, nil, func() uint64 { return 1 }, handset.TransportAuth{ClientCert: bundle.ClientCertFile}); err == nil {
		t.Fatal("expected ServePairedWithHeightAndAuth to fail on unpaired client cert")
	}

	hdrFile := filepath.Join(dir, "mcp-headers.json")
	if err := os.WriteFile(hdrFile, []byte(`{"X-Proxy-MCP":"mcp-secret"}`), 0600); err != nil {
		t.Fatal(err)
	}
	mother, err := circuit.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	expectedToken := strings.Repeat("cd", 32)
	srv := handsettest.StartMTLSProxyAndExchange(t, bundle, mother, map[string]string{
		"X-Proxy-MCP": "mcp-secret",
	}, expectedToken)

	mpub, _ := mother.Public()
	rootsPath := filepath.Join(dir, "roots.json")
	rootsData, _ := json.Marshal(map[string]string{"mother00": base64.StdEncoding.EncodeToString(mpub.Signing)})
	if err := os.WriteFile(rootsPath, rootsData, 0600); err != nil {
		t.Fatal(err)
	}
	profilePath := filepath.Join(dir, "handset.json")
	auth := handset.TransportAuth{
		ClientCert:     bundle.ClientCertFile,
		ClientKey:      bundle.ClientKeyFile,
		AuthHeaderFile: hdrFile,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	ct, st := mcp.NewInMemoryTransports()
	serveErr := make(chan error, 1)
	go func() {
		serveErr <- serveProviderWithRefreshAndAuth(ctx, func(rctx context.Context) (handset.Config, string, time.Time, error) {
			return handset.EnrollWithExpiry(rctx, profilePath, rootsPath, srv.URL, bundle.CAFile, auth)
		}, func(rctx context.Context, cfg handset.Config) (string, time.Time, error) {
			return handset.RefreshWithAuth(rctx, cfg, srv.URL, bundle.CAFile, auth)
		}, srv.URL, bundle.CAFile, st, nil, 2, auth, profilePath)
	}()

	client := mcp.NewClient(&mcp.Implementation{Name: "test-mcp-client", Version: "1"}, &mcp.ClientOptions{
		Capabilities: handset.RuntimeCapabilities(),
	})
	cs, err := client.Connect(ctx, ct, nil)
	if err != nil {
		t.Fatalf("client connect failed: %v", err)
	}
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "register", Arguments: map[string]any{}})
	if err != nil || res.IsError {
		t.Fatalf("register over mTLS MCP failed: res=%+v err=%v", res, err)
	}
	_ = cs.Close()
	cancel()
	if err := <-serveErr; err != nil && !errors.Is(err, context.Canceled) {
		t.Fatalf("serveProviderWithRefreshAndAuth exited with error: %v", err)
	}
}
