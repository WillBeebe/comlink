package exchange

import (
	"context"
	"encoding/json"
	"github.com/WillBeebe/comlink/internal/admission"
	"github.com/WillBeebe/comlink/internal/authority"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/WillBeebe/nexum/v3/circuit"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestAcceptSessionPrincipalAdvancesSameGenerationOnly(t *testing.T) {
	now := time.Now().UTC()
	p1 := authority.Principal{Hash: "h1", SubscriberID: "sub-a", Generation: 1, ExpiresAt: now.Add(5 * time.Minute)}
	p2 := authority.Principal{Hash: "h2", SubscriberID: "sub-a", Generation: 1, ExpiresAt: now.Add(15 * time.Minute)}
	pOld := authority.Principal{Hash: "h0", SubscriberID: "sub-a", Generation: 1, ExpiresAt: now.Add(2 * time.Minute)}
	pNextGen := authority.Principal{Hash: "h3", SubscriberID: "sub-a", Generation: 2, ExpiresAt: now.Add(20 * time.Minute)}
	pOther := authority.Principal{Hash: "h4", SubscriberID: "sub-b", Generation: 1, ExpiresAt: now.Add(20 * time.Minute)}

	g := &Gateway{
		subscribers: map[string]*subscriber{
			"sess-1": {principal: p1, registered: false, done: make(chan struct{})},
		},
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	if g.acceptSessionPrincipal("sess-1", p1, true) {
		t.Fatal("unregistered session accepted when registration required")
	}
	if !g.acceptSessionPrincipal("sess-1", p1, false) {
		t.Fatal("exact principal rejected")
	}
	g.subscribers["sess-1"].registered = true

	// Refresh to newer same-generation principal must succeed and advance s.principal.
	if !g.acceptSessionPrincipal("sess-1", p2, true) {
		t.Fatal("refreshed same-generation principal rejected")
	}
	if g.subscribers["sess-1"].principal != p2 {
		t.Fatalf("principal not advanced: got %+v want %+v", g.subscribers["sess-1"].principal, p2)
	}
	// In-flight grace token of same generation must be accepted without regressing expiry.
	if !g.acceptSessionPrincipal("sess-1", pOld, true) {
		t.Fatal("same-generation grace principal rejected")
	}
	if g.subscribers["sess-1"].principal != p2 {
		t.Fatalf("principal regressed on grace token: got %+v want %+v", g.subscribers["sess-1"].principal, p2)
	}
	// Stale/different generation or different subscriber must be denied.
	if g.acceptSessionPrincipal("sess-1", pNextGen, true) {
		t.Fatal("different generation accepted")
	}
	if g.acceptSessionPrincipal("sess-1", pOther, true) {
		t.Fatal("cross-subscriber principal accepted")
	}
	if g.acceptSessionPrincipal("missing", p2, false) {
		t.Fatal("missing session accepted")
	}
}

func TestChallengeSchemaIncludesRefresh(t *testing.T) {
	var parsed struct {
		Properties struct {
			Purpose struct {
				Enum []string `json:"enum"`
			} `json:"purpose"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(challengeSchema, &parsed); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(parsed.Properties.Purpose.Enum, "refresh") {
		t.Fatalf("challengeSchema missing refresh purpose: %v", parsed.Properties.Purpose.Enum)
	}
}

func TestPublicRefreshEndpointAndSessionExpiryReset(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	issuer, _ := circuit.NewIdentity()
	srv := httptest.NewUnstartedServer(nil)
	audience := "http://" + srv.Listener.Addr().String() + "/mcp"
	a, err := authority.Open(filepath.Join(t.TempDir(), "state"), authority.Config{
		Issuer: issuer, Prefix: "public01", Audience: audience, MaxSubscribers: 8,
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()

	g := &Gateway{
		Server:      mcp.NewServer(&mcp.Implementation{Name: "test-exchange", Version: "1"}, &mcp.ServerOptions{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}),
		Roots:       a.Roots(),
		subscribers: map[string]*subscriber{},
		maxSessions: 8,
	}
	srv.Config.Handler = g.PublicHandler(a)
	srv.Start()
	defer srv.Close()

	// Exercise real HTTP /enroll/mcp refresh and /mcp ping principal advancement.
	owner, _ := circuit.NewIdentity()
	enrollReq, err := admission.Request(owner, "enroll", "", audience, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	chal, err := a.Challenge(ctx, enrollReq)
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
	info1, err := a.VerifyToken(ctx, enrolled.AccessToken, nil)
	if err != nil {
		t.Fatal(err)
	}
	p1 := info1.Extra["comlink"].(authority.Principal)

	// Connect an MCP client using the initial token.
	var tok atomic.Pointer[string]
	initTok := enrolled.AccessToken
	tok.Store(&initTok)
	rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		r = r.Clone(r.Context())
		r.Header = r.Header.Clone()
		r.Header.Set("Authorization", "Bearer "+*tok.Load())
		return http.DefaultTransport.RoundTrip(r)
	})
	client := mcp.NewClient(&mcp.Implementation{Name: "test-handset", Version: "1"}, &mcp.ClientOptions{
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	cs, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: audience, HTTPClient: &http.Client{Transport: rt}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()

	g.mu.Lock()
	sub := g.subscribers[cs.ID()]
	if sub == nil {
		g.mu.Unlock()
		t.Fatal("session not attached")
	}
	sub.registered = true
	g.mu.Unlock()

	time.Sleep(5 * time.Millisecond)
	refReq, err := admission.Request(owner, "refresh", enrolled.SubscriberID, audience, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	refChal, err := a.Challenge(ctx, refReq)
	if err != nil {
		t.Fatal(err)
	}
	refProof, err := admission.Approve(owner, refChal, audience, a.Roots(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	refreshed, err := a.Complete(ctx, refProof)
	if err != nil {
		t.Fatal(err)
	}
	refTok := refreshed.AccessToken
	tok.Store(&refTok)
	if err := cs.Ping(ctx, nil); err != nil {
		t.Fatalf("ping with refreshed token failed: %v", err)
	}
	g.mu.Lock()
	gotP := g.subscribers[cs.ID()].principal
	g.mu.Unlock()
	if gotP.Hash == p1.Hash || !gotP.ExpiresAt.After(p1.ExpiresAt) || gotP.Generation != p1.Generation {
		t.Fatalf("middleware did not advance session principal on ping: old=%+v new=%+v", p1, gotP)
	}
	// Verify server session stays open after an old token EndAccess call.
	if err := a.EndAccess(ctx, p1); err != nil {
		t.Fatalf("EndAccess(old) failed: %v", err)
	}
	if err := cs.Ping(ctx, nil); err != nil {
		t.Fatalf("session dropped after EndAccess(old): %v", err)
	}
	// Verify revocation still terminates the refreshed session immediately.
	revReq, err := admission.Request(owner, "revoke", enrolled.SubscriberID, audience, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	revChal, err := a.Challenge(ctx, revReq)
	if err != nil {
		t.Fatal(err)
	}
	revProof, err := admission.Approve(owner, revChal, audience, a.Roots(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Complete(ctx, revProof); err != nil {
		t.Fatal(err)
	}
	if err := cs.Ping(ctx, nil); err == nil {
		t.Fatal("revoked session still accepted ping")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
