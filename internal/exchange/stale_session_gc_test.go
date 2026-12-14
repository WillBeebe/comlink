package exchange

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/WillBeebe/comlink/internal/admission"
	"github.com/WillBeebe/comlink/internal/authority"
	"github.com/WillBeebe/nexum/v3/circuit"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestSingleNodeDisconnectRetiresTokenImmediately(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	issuer, _ := circuit.NewIdentity()
	srv := httptest.NewUnstartedServer(nil)
	audience := "http://" + srv.Listener.Addr().String() + "/mcp"
	a, err := authority.Open(filepath.Join(t.TempDir(), "state"), authority.Config{
		Issuer: issuer, Prefix: "gcnode01", Audience: audience, MaxSubscribers: 4,
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()

	g := &Gateway{
		Server:      mcp.NewServer(&mcp.Implementation{Name: "test-exchange", Version: "1"}, &mcp.ServerOptions{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}),
		Roots:       a.Roots(),
		subscribers: map[string]*subscriber{},
		maxSessions: 4,
	}
	srv.Config.Handler = g.PublicHandler(a)
	srv.Start()
	defer srv.Close()

	owner, _ := circuit.NewIdentity()
	req, err := admission.Request(owner, "enroll", "", audience, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	chal, err := a.Challenge(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := admission.Approve(owner, chal, audience, a.Roots(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	enrolled, err := a.Complete(ctx, proof)
	if err != nil {
		t.Fatal(err)
	}

	var tok atomic.Pointer[string]
	tok.Store(&enrolled.AccessToken)
	rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		r = r.Clone(r.Context())
		r.Header = r.Header.Clone()
		r.Header.Set("Authorization", "Bearer "+*tok.Load())
		return http.DefaultTransport.RoundTrip(r)
	})
	client := mcp.NewClient(&mcp.Implementation{Name: "gc-client", Version: "1"}, &mcp.ClientOptions{
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	cs, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: audience, HTTPClient: &http.Client{Transport: rt}}, nil)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := a.VerifyToken(ctx, enrolled.AccessToken, nil); err != nil {
		t.Fatalf("token rejected while connected: %v", err)
	}
	if err := cs.Close(); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		g.mu.Lock()
		subs := len(g.subscribers)
		g.mu.Unlock()
		_, verErr := a.VerifyToken(ctx, enrolled.AccessToken, nil)
		if subs == 0 && verErr != nil {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	g.mu.Lock()
	subs := len(g.subscribers)
	g.mu.Unlock()
	_, verErr := a.VerifyToken(ctx, enrolled.AccessToken, nil)
	t.Fatalf("single-node disconnect did not retire token/session: subs=%d verifyErr=%v", subs, verErr)
}

func TestUnregisteredSessionReapedInPilotAndPublicModes(t *testing.T) {
	prev := unregisteredSessionTimeout.Swap(int64(80 * time.Millisecond))
	t.Cleanup(func() { unregisteredSessionTimeout.Store(prev) })

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// 1. Pilot mode (attach passes Principal{}).
	var gPilot *Gateway
	gPilot = &Gateway{
		Server: mcp.NewServer(&mcp.Implementation{Name: "pilot-gc", Version: "1"}, &mcp.ServerOptions{
			Logger:             slog.New(slog.NewTextHandler(io.Discard, nil)),
			InitializedHandler: func(ctx context.Context, r *mcp.InitializedRequest) { gPilot.attachRequest(ctx, r) },
		}),
		subscribers: map[string]*subscriber{},
		maxSessions: 4,
	}
	pilotSrv := httptest.NewServer(gPilot.Handler(admissionTestToken))
	defer pilotSrv.Close()

	pilotRT := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		r = r.Clone(r.Context())
		r.Header = r.Header.Clone()
		r.Header.Set("Authorization", "Bearer "+admissionTestToken)
		return http.DefaultTransport.RoundTrip(r)
	})
	pilotClient := mcp.NewClient(&mcp.Implementation{Name: "idle-pilot", Version: "1"}, nil)
	pcs, err := pilotClient.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: pilotSrv.URL + "/mcp", HTTPClient: &http.Client{Transport: pilotRT}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer pcs.Close()

	// 2. Public mode (attachPrincipal with valid Bearer token, never calling register).
	issuer, _ := circuit.NewIdentity()
	pubSrv := httptest.NewUnstartedServer(nil)
	audience := "http://" + pubSrv.Listener.Addr().String() + "/mcp"
	a, err := authority.Open(filepath.Join(t.TempDir(), "state"), authority.Config{
		Issuer: issuer, Prefix: "gcpub001", Audience: audience, MaxSubscribers: 4,
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()

	gPub := &Gateway{
		Server:      mcp.NewServer(&mcp.Implementation{Name: "pub-gc", Version: "1"}, &mcp.ServerOptions{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}),
		Roots:       a.Roots(),
		subscribers: map[string]*subscriber{},
		maxSessions: 4,
	}
	pubSrv.Config.Handler = gPub.PublicHandler(a)
	pubSrv.Start()
	defer pubSrv.Close()

	owner, _ := circuit.NewIdentity()
	req, _ := admission.Request(owner, "enroll", "", audience, nil, time.Now())
	chal, _ := a.Challenge(ctx, req)
	proof, _ := admission.Approve(owner, chal, audience, a.Roots(), time.Now())
	enrolled, err := a.Complete(ctx, proof)
	if err != nil {
		t.Fatal(err)
	}

	pubRT := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		r = r.Clone(r.Context())
		r.Header = r.Header.Clone()
		r.Header.Set("Authorization", "Bearer "+enrolled.AccessToken)
		return http.DefaultTransport.RoundTrip(r)
	})
	pubClient := mcp.NewClient(&mcp.Implementation{Name: "idle-pub", Version: "1"}, nil)
	pubCS, err := pubClient.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: audience, HTTPClient: &http.Client{Transport: pubRT}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer pubCS.Close()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		gPilot.mu.Lock()
		pilotSubs := len(gPilot.subscribers)
		gPilot.mu.Unlock()
		gPub.mu.Lock()
		pubSubs := len(gPub.subscribers)
		gPub.mu.Unlock()
		_, verErr := a.VerifyToken(ctx, enrolled.AccessToken, nil)
		if pilotSubs == 0 && pubSubs == 0 && verErr != nil {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	gPilot.mu.Lock()
	pilotSubs := len(gPilot.subscribers)
	gPilot.mu.Unlock()
	gPub.mu.Lock()
	pubSubs := len(gPub.subscribers)
	gPub.mu.Unlock()
	_, verErr := a.VerifyToken(ctx, enrolled.AccessToken, nil)
	t.Fatalf("unregistered sessions not reaped: pilotSubs=%d pubSubs=%d verifyErr=%v", pilotSubs, pubSubs, verErr)
}
