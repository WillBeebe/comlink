package authority

import (
	"context"
	"errors"
	"github.com/WillBeebe/comlink/internal/admission"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/WillBeebe/comlink/internal/ownership"
	"github.com/WillBeebe/nexum/v3/circuit"
)

type failingRevoker struct {
	target ownership.Revoker
	fail   atomic.Bool
}

func (f *failingRevoker) Invalidate(ctx context.Context, in ownership.Invalidation) error {
	if f.fail.Load() {
		return context.DeadlineExceeded
	}
	return f.target.Invalidate(ctx, in)
}
func principalFor(t *testing.T, a *Authority, e admission.Enrollment) Principal {
	t.Helper()
	info, err := a.VerifyToken(context.Background(), e.AccessToken, nil)
	if err != nil {
		t.Fatal(err)
	}
	return info.Extra["comlink"].(Principal)
}
func TestRemoteConsentRevocationAndRestart(t *testing.T) {
	ctx := context.Background()
	a, cfgA, _ := fixture(t)
	issuerB, _ := circuit.NewIdentity()
	cfgB := cfgA
	cfgB.Issuer = issuerB
	cfgB.Prefix = "comlink2"
	bdir := filepath.Join(t.TempDir(), "authority")
	b, err := Open(bdir, cfgB, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.Close() })
	pubA, _ := cfgA.Issuer.Public()
	pubB, _ := cfgB.Issuer.Public()
	issuers := map[string]ownership.Issuer{"a": {Key: pubA.Signing, Prefixes: []string{cfgA.Prefix}}, "b": {Key: pubB.Signing, Prefixes: []string{cfgB.Prefix}}}
	floorsDir := t.TempDir()
	os.Chmod(floorsDir, 0700)
	gates, err := ownership.OpenAuthorizations(floorsDir, 100, issuers, func(context.Context, ownership.Invalidation) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { gates.Close() })
	transport := &failingRevoker{target: gates}
	config := func(owner string) RemoteConfig {
		return RemoteConfig{Owner: owner, Issuers: issuers, Destinations: []ownership.Revoker{transport}}
	}
	if err = a.ConfigureRemote(ctx, config("a")); err != nil {
		t.Fatal(err)
	}
	if err = b.ConfigureRemote(ctx, config("b")); err != nil {
		t.Fatal(err)
	}
	alice, _ := circuit.NewIdentity()
	bob, _ := circuit.NewIdentity()
	ea, err := complete(t, a, alice, "enroll", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	eb, err := complete(t, b, bob, "enroll", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	eph, _ := circuit.Ephemeral()
	packet := circuit.Packet{Kind: "comlink.circuit", Epoch: circuit.SessionEpoch("local-alice-session"), Call: circuit.RandomID(), From: ea.Credential.Number, To: eb.Credential.Number, Type: "dial", Seq: 1, Key: eph.PublicKey().Bytes()}
	packet.Sign(alice)
	req := PermitRequest{Route: ownership.Route{Partition: ownership.CircuitPartition(packet.From), Owner: "delivery", Epoch: 1}, Caller: packet.From, Callee: packet.To, Credential: ea.Credential, Packet: packet}
	pa, err := a.RemotePermit(ctx, principalFor(t, a, ea), "local-alice-session", req)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = b.RemotePermit(ctx, principalFor(t, b, eb), "local-bob-session", req); err == nil {
		t.Fatal("default-deny consent minted remote grant")
	}
	eb, err = complete(t, b, bob, "policy", eb.SubscriberID, &admission.CallPolicy{Incoming: true, Allowed: []string{ea.Credential.Number}})
	if err != nil {
		t.Fatal(err)
	}
	pb, err := b.RemotePermit(ctx, principalFor(t, b, eb), "local-bob-session", req)
	if err != nil {
		t.Fatal(err)
	}
	frame := ownership.Forward{Route: req.Route, Credential: req.Credential, Packet: packet, Permits: []ownership.Permit{pa, pb}}
	entered, release, used := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	releaseOnce := sync.OnceFunc(func() { close(release) })
	t.Cleanup(releaseOnce)
	go func() {
		used <- gates.Use(ctx, "a", frame, func(context.Context) error { close(entered); <-release; return nil })
	}()
	<-entered
	// Prepare the owner proof outside the competing goroutine so fixture failures
	// cannot silently terminate it without reporting a completion.
	r, _ := admission.Request(bob, "policy", eb.SubscriberID, b.Audience(), &admission.CallPolicy{Incoming: false}, time.Now())
	challenge, err := b.Challenge(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := admission.Approve(bob, challenge, b.Audience(), b.Roots(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	changed := make(chan error, 1)
	go func() { _, err := b.Complete(ctx, proof); changed <- err }()
	select {
	case err := <-changed:
		t.Fatal("policy acknowledged while old delivery was in flight", err)
	case <-time.After(30 * time.Millisecond):
	}
	releaseOnce()
	if err = <-used; err != nil {
		t.Fatal(err)
	}
	if err = <-changed; err != nil {
		t.Fatal(err)
	}
	if err = gates.Use(ctx, "a", frame, func(context.Context) error { t.Error("delivery after consent withdrawal"); return nil }); !errors.Is(err, ownership.ErrFenced) {
		t.Fatal(err)
	}
	gates.Close()
	gates, err = ownership.OpenAuthorizations(floorsDir, 100, issuers, func(context.Context, ownership.Invalidation) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	transport.target = gates
	if err = gates.Use(ctx, "a", frame, func(context.Context) error { return nil }); !errors.Is(err, ownership.ErrFenced) {
		t.Fatal("restart lost revocation floor", err)
	}
	// The same endpoint cannot occupy a second owner/circuit, and a late close
	// cannot release its replacement reservation. Old dial IDs stay replayed.
	competing := req
	competing.Packet.Call = circuit.RandomID()
	competing.Packet.Sign(alice)
	if _, err = a.RemotePermit(ctx, principalFor(t, a, ea), "local-alice-session", competing); err == nil {
		t.Fatal("endpoint reserved twice across owners")
	}
	badPartition := req
	badPartition.Route.Partition = "calls-comlink2"
	if _, err = a.RemotePermit(ctx, principalFor(t, a, ea), "local-alice-session", badPartition); err == nil {
		t.Fatal("caller selected another circuit partition")
	}
	closed := ownership.Closure{Route: req.Route, Number: ea.Credential.Number, Call: packet.Call, Generation: pa.Generation}
	if err = a.CloseRemoteReservation(ctx, "delivery", closed); err != nil {
		t.Fatal(err)
	}
	if _, err = a.RemotePermit(ctx, principalFor(t, a, ea), "local-alice-session", req); err == nil {
		t.Fatal("closed dial ID replayed")
	}
	if _, err = a.RemotePermit(ctx, principalFor(t, a, ea), "local-alice-session", competing); err != nil {
		t.Fatal(err)
	}
	if err = a.CloseRemoteReservation(ctx, "delivery", closed); err != nil {
		t.Fatal(err)
	}
	third := competing
	third.Packet.Call = circuit.RandomID()
	third.Packet.Sign(alice)
	if _, err = a.RemotePermit(ctx, principalFor(t, a, ea), "local-alice-session", third); err == nil {
		t.Fatal("stale close freed newer reservation")
	}
	if err = a.EndAccess(ctx, principalFor(t, a, ea)); err != nil {
		t.Fatal(err)
	}
	// A disconnected delivery owner must prevent a successful revoke response.
	transport.fail.Store(true)
	if _, err = complete(t, b, bob, "revoke", eb.SubscriberID, nil); err == nil {
		t.Fatal("unreachable receiver reported successful revoke")
	}
	if _, err = b.LookupPeer(ctx, eb.Credential.Number); err == nil {
		t.Fatal("failed cleanup undid durable revoke")
	}
	b.Close()
	b, err = Open(bdir, cfgB, false)
	if err != nil {
		t.Fatal(err)
	}
	if err = b.ConfigureRemote(ctx, config("b")); err == nil {
		t.Fatal("restart bypassed incomplete remote cleanup")
	}
	transport.fail.Store(false)
	if err = b.ConfigureRemote(ctx, config("b")); err != nil {
		t.Fatal(err)
	}
	if err = gates.Use(ctx, "a", frame, func(context.Context) error { return nil }); !errors.Is(err, ownership.ErrFenced) {
		t.Fatal(err)
	}
}

func TestRemotePermitMultiCallUpTo128AndSelectiveClose(t *testing.T) {
	ctx := context.Background()
	a, cfgA, _ := fixture(t)
	pubA, _ := cfgA.Issuer.Public()
	issuers := map[string]ownership.Issuer{"a": {Key: pubA.Signing, Prefixes: []string{cfgA.Prefix}}}
	floorsDir := t.TempDir()
	_ = os.Chmod(floorsDir, 0700)
	gates, err := ownership.OpenAuthorizations(floorsDir, 100, issuers, func(context.Context, ownership.Invalidation) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { gates.Close() })
	if err = a.ConfigureRemote(ctx, RemoteConfig{Owner: "a", Issuers: issuers, Destinations: []ownership.Revoker{gates}}); err != nil {
		t.Fatal(err)
	}
	alice, _ := circuit.NewIdentity()
	bob, _ := circuit.NewIdentity()
	ea, err := complete(t, a, alice, "enroll", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	eb, err := complete(t, a, bob, "enroll", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	p := principalFor(t, a, ea)
	route := ownership.Route{Partition: ownership.CircuitPartition(ea.Credential.Number), Owner: "delivery", Epoch: 1}

	const maxCalls = 128
	dials := make([]circuit.Packet, maxCalls)
	for i := range maxCalls {
		eph, _ := circuit.Ephemeral()
		pkt := circuit.Packet{
			Kind: "comlink.circuit", Epoch: circuit.SessionEpoch("local-alice-session"),
			Call: circuit.RandomID(), From: ea.Credential.Number, To: eb.Credential.Number,
			Type: "dial", Seq: 1, Key: eph.PublicKey().Bytes(),
		}
		pkt.Sign(alice)
		dials[i] = pkt
		req := PermitRequest{Route: route, Caller: pkt.From, Callee: pkt.To, MaxCalls: maxCalls, Credential: ea.Credential, Packet: pkt}
		grant, err := a.RemotePermit(ctx, p, "local-alice-session", req)
		if err != nil {
			t.Fatalf("call %d rejected: %v", i, err)
		}
		if grant.MaxCalls != maxCalls {
			t.Fatalf("grant MaxCalls=%d want %d", grant.MaxCalls, maxCalls)
		}
	}

	// 129th concurrent call must fail.
	eph129, _ := circuit.Ephemeral()
	over := circuit.Packet{
		Kind: "comlink.circuit", Epoch: circuit.SessionEpoch("local-alice-session"),
		Call: circuit.RandomID(), From: ea.Credential.Number, To: eb.Credential.Number,
		Type: "dial", Seq: 1, Key: eph129.PublicKey().Bytes(),
	}
	over.Sign(alice)
	if _, err := a.RemotePermit(ctx, p, "local-alice-session", PermitRequest{
		Route: route, Caller: over.From, Callee: over.To, MaxCalls: maxCalls, Credential: ea.Credential, Packet: over,
	}); err == nil {
		t.Fatal("129th concurrent remote reservation succeeded")
	}

	// Verify RemoteCall and AcceptRemoteEvent see each concurrent call independently.
	for i := range maxCalls {
		if _, err := a.RemoteCall(ctx, p, dials[i].Call); err != nil {
			t.Fatalf("RemoteCall(%d) failed: %v", i, err)
		}
		if !a.AcceptRemoteEvent("delivery", ownership.Closure{Route: route, Number: ea.Credential.Number, Call: dials[i].Call, Generation: p.Generation}) {
			t.Fatalf("AcceptRemoteEvent(%d) false", i)
		}
	}

	// Closing one call preserves the remaining 127 and frees 1 slot.
	closed := ownership.Closure{Route: route, Number: ea.Credential.Number, Call: dials[0].Call, Generation: p.Generation}
	if err := a.CloseRemoteReservation(ctx, "delivery", closed); err != nil {
		t.Fatal(err)
	}
	if a.AcceptRemoteEvent("delivery", closed) {
		t.Fatal("closed reservation still accepted events")
	}
	if !a.AcceptRemoteEvent("delivery", ownership.Closure{Route: route, Number: ea.Credential.Number, Call: dials[1].Call, Generation: p.Generation}) {
		t.Fatal("closing call 0 dropped concurrent call 1")
	}
	if _, err := a.RemotePermit(ctx, p, "local-alice-session", PermitRequest{
		Route: route, Caller: over.From, Callee: over.To, MaxCalls: maxCalls, Credential: ea.Credential, Packet: over,
	}); err != nil {
		t.Fatalf("freed slot was not reusable: %v", err)
	}
}
