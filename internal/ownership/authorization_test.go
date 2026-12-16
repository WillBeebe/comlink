package ownership

import (
	"bytes"
	"context"
	"errors"
	"os"
	"testing"
	"time"
)

func TestGrantLifetimeBoundsConsumerAndRejectsSubstitution(t *testing.T) {
	in, _, _, mother := packet(t)
	pub, _ := mother.Public()
	dir := t.TempDir()
	os.Chmod(dir, 0700)
	grants, err := OpenAuthorizations(dir, 100, map[string]Issuer{"a": {Key: pub.Signing, Prefixes: []string{"route000"}}}, func(context.Context, Invalidation) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	defer grants.Close()
	in.Route = Route{CircuitPartition(in.Packet.From), "b", 1}
	expires := time.Now().Add(100 * time.Millisecond)
	for _, number := range []string{in.Packet.From, in.Packet.To} {
		p := Permit{Owner: "a", Number: number, Generation: 1, Route: in.Route, PacketHash: in.Packet.Hash(), Caller: in.Packet.From, Callee: in.Packet.To, ExpiresAt: expires}
		p.Sign(mother.Signing)
		in.Permits = append(in.Permits, p)
	}
	changed := in
	changed.Route.Epoch++
	if err := grants.Use(context.Background(), "a", changed, clean); !errors.Is(err, ErrFenced) {
		t.Fatal("permit moved to another owner epoch", err)
	}
	if err := grants.Use(context.Background(), "another-home", in, clean); !errors.Is(err, ErrFenced) {
		t.Fatal("permit moved to another transport owner", err)
	}
	changed = in
	changed.Permits = changed.Permits[:1]
	if err := grants.Use(context.Background(), "a", changed, clean); !errors.Is(err, ErrFenced) {
		t.Fatal("one endpoint granted for both", err)
	}
	err = grants.Use(context.Background(), "a", in, func(ctx context.Context) error {
		deadline, ok := ctx.Deadline()
		if !ok || !deadline.Equal(expires) {
			t.Error("consumer did not inherit grant expiry")
		}
		<-ctx.Done()
		return ctx.Err()
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	if err := grants.Use(context.Background(), "a", in, clean); !errors.Is(err, ErrFenced) {
		t.Fatal("expired grant reused", err)
	}
}

func TestInvalidationRetryPreservesFloorAndNewGeneration(t *testing.T) {
	in, _, _, mother := packet(t)
	pub, _ := mother.Public()
	dir := t.TempDir()
	os.Chmod(dir, 0700)
	issuers := map[string]Issuer{"a": {Key: pub.Signing, Prefixes: []string{"route000"}}}
	liveGeneration, attempts := int64(1), 0
	cleanupFailed := errors.New("cleanup unavailable")
	grants, err := OpenAuthorizations(dir, 100, issuers, func(_ context.Context, in Invalidation) error {
		attempts++
		if attempts == 1 {
			return cleanupFailed
		}
		if liveGeneration < in.Minimum {
			liveGeneration = 0
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if grants != nil {
			grants.Close()
		}
	}()
	in.Route = Route{CircuitPartition(in.Packet.From), "b", 1}
	for _, number := range []string{in.Packet.From, in.Packet.To} {
		p := Permit{Owner: "a", Number: number, Generation: 1, Route: in.Route, PacketHash: in.Packet.Hash(), Caller: in.Packet.From, Callee: in.Packet.To, ExpiresAt: time.Now().Add(PermitTTL)}
		p.Sign(mother.Signing)
		in.Permits = append(in.Permits, p)
	}
	change := Invalidation{Owner: "a", Number: in.Packet.From, Minimum: 2}
	if err := grants.Invalidate(context.Background(), change); !errors.Is(err, cleanupFailed) {
		t.Fatal("failed cleanup acknowledged", err)
	}
	if err := grants.Use(context.Background(), "a", in, clean); !errors.Is(err, ErrFenced) {
		t.Fatal("failed cleanup reopened stale grants", err)
	}
	if err := grants.Invalidate(context.Background(), change); err != nil || liveGeneration != 0 || attempts != 2 {
		t.Fatal("retry did not finish cleanup", err, liveGeneration, attempts)
	}
	liveGeneration = 2
	in.Permits[0].Generation = 2
	in.Permits[0].Sign(mother.Signing)
	if err := grants.Invalidate(context.Background(), change); err != nil || liveGeneration != 2 {
		t.Fatal("delayed retry discarded newer generation", err, liveGeneration)
	}
	if err := grants.Use(context.Background(), "a", in, clean); err != nil {
		t.Fatal("new generation refused", err)
	}
	if err := grants.Close(); err != nil {
		t.Fatal(err)
	}
	grants, err = OpenAuthorizations(dir, 100, issuers, func(context.Context, Invalidation) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	in.Permits[0].Generation = 1
	in.Permits[0].Sign(mother.Signing)
	if err := grants.Use(context.Background(), "a", in, clean); !errors.Is(err, ErrFenced) {
		t.Fatal("restart lost generation floor", err)
	}
}

func TestPermitAllowsBoundedClockLeadWithoutExtendingConsumer(t *testing.T) {
	in, _, _, mother := packet(t)
	pub, _ := mother.Public()
	dir := t.TempDir()
	os.Chmod(dir, 0700)
	issuers := map[string]Issuer{"a": {Key: pub.Signing, Prefixes: []string{"route000"}}}
	auth, err := OpenAuthorizations(dir, 100, issuers, func(context.Context, Invalidation) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	defer auth.Close()
	in.Route = Route{CircuitPartition(in.Packet.From), "b", 1}
	for _, number := range []string{in.Packet.From, in.Packet.To} {
		p := Permit{Owner: "a", Number: number, Generation: 1, Route: in.Route, PacketHash: in.Packet.Hash(), Caller: in.Packet.From, Callee: in.Packet.To, ExpiresAt: time.Now().Add(PermitTTL + 100*time.Millisecond)}
		p.Sign(mother.Signing)
		in.Permits = append(in.Permits, p)
	}
	if err := VerifyPermit(issuers, in.Permits[0], in.Route, in.Packet.Hash(), in.Packet.From, in.Packet.To); err != nil {
		t.Fatal("bounded clock lead refused", err)
	}
	before := time.Now()
	if err := auth.Use(context.Background(), "a", in, func(ctx context.Context) error {
		deadline, ok := ctx.Deadline()
		if !ok || deadline.After(before.Add(PermitTTL+20*time.Millisecond)) {
			t.Fatal("clock allowance extended delivery lifetime")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	in.Permits[0].ExpiresAt = time.Now().Add(PermitTTL + PermitClockSkew + time.Second)
	in.Permits[0].Sign(mother.Signing)
	if err := auth.Use(context.Background(), "a", in, clean); err == nil {
		t.Fatal("unbounded future grant allowed")
	}
}

func TestPermitWireDomainCanonical(t *testing.T) {
	want := []byte("comlink/owner-permit/v1\x00")
	if got := (Permit{}).wire(); !bytes.HasPrefix(got, want) {
		t.Fatalf("Permit.wire() prefix mismatch: got %q, want prefix %q", got[:min(len(got), len(want)+20)], want)
	}
}
