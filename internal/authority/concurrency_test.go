package authority

import (
	"context"
	"github.com/WillBeebe/comlink/internal/admission"
	"github.com/WillBeebe/nexum/v3/circuit"
	"testing"
	"time"
)

func TestIdentityLeasesParallelAndRevocationOrdered(t *testing.T) {
	a, _, _ := fixture(t)
	ctx := context.Background()
	owner, _ := circuit.NewIdentity()
	alice, err := complete(t, a, owner, "enroll", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	other, _ := circuit.NewIdentity()
	bob, err := complete(t, a, other, "enroll", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	// Deliberately select distinct stripes; a collision may serialize writers.
	for leaseIndex(alice.SubscriberID) == leaseIndex(bob.SubscriberID) {
		other, _ = circuit.NewIdentity()
		bob, err = complete(t, a, other, "enroll", "", nil)
		if err != nil {
			t.Fatal(err)
		}
	}
	ai, _ := a.VerifyToken(ctx, alice.AccessToken, nil)
	ap := ai.Extra["comlink"].(Principal)
	bi, _ := a.VerifyToken(ctx, bob.AccessToken, nil)
	bp := bi.Extra["comlink"].(Principal)
	request, _ := admission.Request(owner, "revoke", alice.SubscriberID, a.Audience(), nil, time.Now())
	challenge, err := a.Challenge(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := admission.Approve(owner, challenge, a.Audience(), a.Roots(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	entered, release, used := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() { used <- a.Use(ctx, ap, func(Subscriber) error { close(entered); <-release; return nil }) }()
	<-entered
	revoked := make(chan error, 1)
	go func() { _, e := a.Complete(ctx, proof); revoked <- e }()
	select {
	case e := <-revoked:
		close(release)
		t.Fatalf("revocation overtook active use: %v", e)
	case <-time.After(30 * time.Millisecond):
	}
	unrelated := make(chan error, 1)
	go func() { unrelated <- a.Use(ctx, bp, func(Subscriber) error { return nil }) }()
	select {
	case e := <-unrelated:
		if e != nil {
			t.Error(e)
		}
	case <-time.After(time.Second):
		t.Error("unrelated identity blocked behind revocation")
	}
	close(release)
	if e := <-used; e != nil {
		t.Fatal(e)
	}
	if e := <-revoked; e != nil {
		t.Fatal(e)
	}
	if e := a.Use(ctx, ap, func(Subscriber) error { t.Error("revoked callback invoked"); return nil }); e == nil {
		t.Fatal("revoked use accepted")
	}
}

func TestPeerLeaseOrdersPolicyAndDoesNotExposeMutableCache(t *testing.T) {
	a, _, _ := fixture(t)
	ctx := context.Background()
	owner, _ := circuit.NewIdentity()
	peerOwner, _ := circuit.NewIdentity()
	caller, e := complete(t, a, owner, "enroll", "", nil)
	if e != nil {
		t.Fatal(e)
	}
	peer, e := complete(t, a, peerOwner, "enroll", "", nil)
	if e != nil {
		t.Fatal(e)
	}
	peer, e = complete(t, a, peerOwner, "policy", peer.SubscriberID, &admission.CallPolicy{Incoming: true, AllowUnknown: true})
	if e != nil {
		t.Fatal(e)
	}
	info, _ := a.VerifyToken(ctx, caller.AccessToken, nil)
	p := info.Extra["comlink"].(Principal)
	request, _ := admission.Request(peerOwner, "policy", peer.SubscriberID, a.Audience(), &admission.CallPolicy{Incoming: false}, time.Now())
	challenge, e := a.Challenge(ctx, request)
	if e != nil {
		t.Fatal(e)
	}
	proof, e := admission.Approve(peerOwner, challenge, a.Audience(), a.Roots(), time.Now())
	if e != nil {
		t.Fatal(e)
	}
	entered, release, used := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		used <- a.UsePeer(ctx, p, peer.Credential.Number, func(s Subscriber) error {
			if err := a.AdmitPeer(ctx, s, peer.Credential.Number); err != nil {
				return err
			}
			s.Credential.Owner.Signing[0] ^= 255 // callback cannot corrupt a future authorization snapshot
			close(entered)
			<-release
			return nil
		})
	}()
	select {
	case <-entered:
	case e := <-used:
		t.Fatal(e)
	}
	changed := make(chan error, 1)
	go func() { _, e := a.Complete(ctx, proof); changed <- e }()
	select {
	case e := <-changed:
		close(release)
		t.Fatalf("policy overtook peer operation: %v", e)
	case <-time.After(30 * time.Millisecond):
	}
	close(release)
	if e := <-used; e != nil {
		t.Fatal(e)
	}
	if e := <-changed; e != nil {
		t.Fatal(e)
	}
	if e := a.UsePeer(ctx, p, peer.Credential.Number, func(s Subscriber) error {
		if s.Credential.Admitted(a.Roots()) != nil {
			t.Error("snapshot mutated")
		}
		return a.AdmitPeer(ctx, s, peer.Credential.Number)
	}); e == nil {
		t.Fatal("recipient opt-out ignored")
	}
}

func TestOppositePeerLeasesNoDeadlock(t *testing.T) {
	a, _, _ := fixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	x, _ := circuit.NewIdentity()
	y, _ := circuit.NewIdentity()
	first, _ := complete(t, a, x, "enroll", "", nil)
	second, _ := complete(t, a, y, "enroll", "", nil)
	ai, _ := a.VerifyToken(ctx, first.AccessToken, nil)
	bi, _ := a.VerifyToken(ctx, second.AccessToken, nil)
	done := make(chan error, 2)
	for _, pair := range []struct {
		p Principal
		n string
	}{{ai.Extra["comlink"].(Principal), second.Credential.Number}, {bi.Extra["comlink"].(Principal), first.Credential.Number}} {
		go func() {
			for range 100 {
				if e := a.UsePeer(ctx, pair.p, pair.n, func(Subscriber) error { return nil }); e != nil {
					done <- e
					return
				}
			}
			done <- nil
		}()
	}
	for range 2 {
		select {
		case e := <-done:
			if e != nil {
				t.Fatal(e)
			}
		case <-ctx.Done():
			t.Fatal("opposite directions deadlocked")
		}
	}
}

func TestUnrelatedIdentityContinuesDuringDisconnectFence(t *testing.T) {
	a, _, _ := fixture(t)
	ctx := context.Background()
	x, _ := circuit.NewIdentity()
	y, _ := circuit.NewIdentity()
	first, e := complete(t, a, x, "enroll", "", nil)
	if e != nil {
		t.Fatal(e)
	}
	second, e := complete(t, a, y, "enroll", "", nil)
	if e != nil {
		t.Fatal(e)
	}
	for leaseIndex(first.SubscriberID) == leaseIndex(second.SubscriberID) {
		y, _ = circuit.NewIdentity()
		second, e = complete(t, a, y, "enroll", "", nil)
		if e != nil {
			t.Fatal(e)
		}
	}
	info, e := a.VerifyToken(ctx, second.AccessToken, nil)
	if e != nil {
		t.Fatal(e)
	}
	p := info.Extra["comlink"].(Principal)
	request, _ := admission.Request(x, "revoke", first.SubscriberID, a.Audience(), nil, time.Now())
	challenge, e := a.Challenge(ctx, request)
	if e != nil {
		t.Fatal(e)
	}
	proof, e := admission.Approve(x, challenge, a.Audience(), a.Roots(), time.Now())
	if e != nil {
		t.Fatal(e)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	a.OnInvalidate = func(context.Context, string) (func(context.Context) error, error) {
		close(entered)
		<-release
		return nil, nil
	}
	revoked := make(chan error, 1)
	go func() { _, e := a.Complete(ctx, proof); revoked <- e }()
	<-entered
	used := make(chan error, 1)
	go func() { used <- a.Use(ctx, p, func(Subscriber) error { return nil }) }()
	select {
	case e := <-used:
		if e != nil {
			t.Error(e)
		}
	case <-time.After(time.Second):
		t.Error("another identity blocked behind disconnect fence")
	}
	close(release)
	if e := <-revoked; e != nil {
		t.Fatal(e)
	}
}
