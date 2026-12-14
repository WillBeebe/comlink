package exchange_test

// Opt-in two-host fixture. This file is excluded from production binaries.
// Run only in an isolated network with ingress limited to the load generator.
import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/WillBeebe/comlink/internal/admission"
	"github.com/WillBeebe/comlink/internal/authority"
	"github.com/WillBeebe/comlink/internal/exchange"
	"github.com/WillBeebe/nexum/v3/circuit"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestScaleRemoteServer(t *testing.T) {
	addr := os.Getenv("COMLINK_SCALE_LISTEN")
	if addr == "" {
		t.Skip("opt-in isolated remote scale server")
	}
	host, _, err := net.SplitHostPort(addr)
	ip := net.ParseIP(host)
	if err != nil || ip == nil || (!ip.IsPrivate() && !ip.IsLoopback()) {
		t.Fatal("explicit private or loopback bind required")
	}
	seconds := 5400
	if raw := os.Getenv("COMLINK_SCALE_SERVER_SECONDS"); raw != "" {
		seconds, err = strconv.Atoi(raw)
		if err != nil || seconds < 1 || seconds > 5400 {
			t.Fatal("server seconds must be 1..5400")
		}
	}
	signalCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(signalCtx, time.Duration(seconds)*time.Second)
	defer cancel()
	issuer, err := circuit.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	scheme := "http"
	if os.Getenv("COMLINK_SCALE_TLS_CERT") != "" {
		scheme = "https"
	}
	a, err := authority.Open(filepath.Join(t.TempDir(), "authority"), authority.Config{Issuer: issuer, Prefix: "scale000", Audience: scheme + "://" + addr + "/mcp", MaxSubscribers: 10000}, true)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	g, err := exchange.New(ctx, os.Getenv("COMLINK_TEST_SWITCH"), os.Getenv("COMLINK_TEST_CODEC"), a.Roots())
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	limits := exchange.DefaultPublicRateLimits()
	limits.MaxSessions = 1000000
	limits.MaxPeerSessions = 1000000
	limits.TotalRPS = 1000000
	limits.MCPRPS = 1000000
	limits.PeerRPS = 1000000
	limits.AgentRPS = 1000000
	limits.InitializeRPS = 1000000
	limits.InitializePeerRPS = 1000000
	limits.EnrollmentRPS = 1000000
	limits.EnrollmentPeerRPS = 1000000
	limits.MaxRequests = 1000000
	limits.MaxPeerRequests = 1000000
	handler, err := g.PublicHandlerWithLimits(a, limits)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second}
	defer server.Close()
	raw, _ := json.Marshal(a.Roots())
	if err := os.WriteFile(os.Getenv("COMLINK_SCALE_ROOTS"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	t.Log("remote scale server ready", addr)
	go func() { <-ctx.Done(); server.Close() }()
	if scheme == "https" {
		err = server.ServeTLS(listener, os.Getenv("COMLINK_SCALE_TLS_CERT"), os.Getenv("COMLINK_SCALE_TLS_KEY"))
	} else {
		err = server.Serve(listener)
	}
	if err != nil && err != http.ErrServerClosed {
		t.Fatal(err)
	}
}

func remoteScaleOperation(t *testing.T, ctx context.Context, audience string) func(circuit.Identity, string, string, *admission.CallPolicy) admission.Enrollment {
	t.Helper()
	raw, err := os.ReadFile(os.Getenv("COMLINK_SCALE_ROOTS"))
	var roots map[string]string
	if err != nil || json.Unmarshal(raw, &roots) != nil || len(roots) == 0 {
		t.Fatal("pinned test roots required")
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "remote-scale-enrollment", Version: "1"}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: strings.TrimSuffix(audience, "/mcp") + "/enroll/mcp", HTTPClient: &http.Client{Transport: remoteScaleTransport(t)}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { session.Close() })
	agent := &acceptanceAgent{session: session}
	return func(id circuit.Identity, purpose, subscriber string, policy *admission.CallPolicy) admission.Enrollment {
		req, err := admission.Request(id, purpose, subscriber, audience, policy, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		var challenge admission.Challenge
		if err := acceptanceTool(ctx, agent, "identity.challenge", req, &challenge); err != nil {
			t.Fatal("remote challenge", err)
		}
		complete, err := admission.Approve(id, challenge, audience, roots, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		var out admission.Enrollment
		if err := acceptanceTool(ctx, agent, "identity.complete", complete, &out); err != nil {
			t.Fatal("remote complete", err)
		}
		return out
	}
}

func remoteScaleTransport(t *testing.T) *http.Transport {
	t.Helper()
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if path := os.Getenv("COMLINK_SCALE_CA"); path != "" {
		raw, err := os.ReadFile(path)
		roots := x509.NewCertPool()
		if err != nil || !roots.AppendCertsFromPEM(raw) {
			t.Fatal("test CA required")
		}
		transport.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	}
	return transport
}
