package authority

import (
	"context"
	"errors"
	"github.com/WillBeebe/comlink/internal/admission"
	"testing"
	"time"

	"github.com/WillBeebe/nexum/v3/circuit"
)

func TestRefreshPreservesGenerationAndCapsTokens(t *testing.T) {
	a, _, _ := fixture(t)
	owner, _ := circuit.NewIdentity()
	enrolled, err := complete(t, a, owner, "enroll", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	info0, err := a.VerifyToken(context.Background(), enrolled.AccessToken, nil)
	if err != nil {
		t.Fatal(err)
	}
	p0 := info0.Extra["comlink"].(Principal)

	invalidations := 0
	a.OnInvalidate = func(context.Context, string) (func(context.Context) error, error) {
		invalidations++
		return nil, nil
	}

	tokens := []string{enrolled.AccessToken}
	for i := 0; i < 5; i++ {
		time.Sleep(2 * time.Millisecond)
		refreshed, err := complete(t, a, owner, "refresh", enrolled.SubscriberID, nil)
		if err != nil {
			t.Fatalf("refresh %d failed: %v", i, err)
		}
		info, err := a.VerifyToken(context.Background(), refreshed.AccessToken, nil)
		if err != nil {
			t.Fatalf("verify refreshed %d failed: %v", i, err)
		}
		p := info.Extra["comlink"].(Principal)
		if p.Generation != p0.Generation {
			t.Fatalf("refresh %d bumped generation: got %d want %d", i, p.Generation, p0.Generation)
		}
		if !p.ExpiresAt.After(p0.ExpiresAt) {
			t.Fatalf("refresh %d did not extend expiry: got %v initial %v", i, p.ExpiresAt, p0.ExpiresAt)
		}
		tokens = append(tokens, refreshed.AccessToken)
		a.mu.RLock()
		count := 0
		for _, tok := range a.tokens {
			if tok.SubscriberID == enrolled.SubscriberID {
				count++
			}
		}
		a.mu.RUnlock()
		if count > 2 {
			t.Fatalf("refresh %d leaked tokens: got %d want <=2", i, count)
		}
	}
	if invalidations != 0 {
		t.Fatalf("refresh unexpectedly invalidated session %d times", invalidations)
	}
	// Oldest tokens must be evicted; newest and immediately preceding grace token remain valid.
	if _, err := a.VerifyToken(context.Background(), tokens[0], nil); err == nil {
		t.Fatal("initial evicted token still accepted")
	}
	if _, err := a.VerifyToken(context.Background(), tokens[len(tokens)-2], nil); err != nil {
		t.Fatalf("grace token rejected: %v", err)
	}
	if _, err := a.VerifyToken(context.Background(), tokens[len(tokens)-1], nil); err != nil {
		t.Fatalf("latest refreshed token rejected: %v", err)
	}
}

func TestRefreshDeniedWithoutActiveToken(t *testing.T) {
	a, _, _ := fixture(t)
	owner, _ := circuit.NewIdentity()
	// Unknown subscriber cannot refresh.
	if _, err := complete(t, a, owner, "refresh", "", nil); !errors.Is(err, admission.ErrDenied) {
		t.Fatalf("unknown subscriber refresh: got %v want admission.ErrDenied", err)
	}
	enrolled, err := complete(t, a, owner, "enroll", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	// Expire the only active token; refresh must fail closed (caller must use "access").
	info, err := a.VerifyToken(context.Background(), enrolled.AccessToken, nil)
	if err != nil {
		t.Fatal(err)
	}
	p := info.Extra["comlink"].(Principal)
	p.ExpiresAt = time.Now().Add(-time.Second)
	a.mu.Lock()
	a.tokens[p.Hash] = p
	a.mu.Unlock()
	if _, err := complete(t, a, owner, "refresh", enrolled.SubscriberID, nil); !errors.Is(err, admission.ErrDenied) {
		t.Fatalf("expired subscriber refresh: got %v want admission.ErrDenied", err)
	}
}

func TestRefreshInvalidatedByPolicyAccessAndRevoke(t *testing.T) {
	a, _, _ := fixture(t)
	owner, _ := circuit.NewIdentity()
	enrolled, err := complete(t, a, owner, "enroll", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(2 * time.Millisecond)
	refreshed, err := complete(t, a, owner, "refresh", enrolled.SubscriberID, nil)
	if err != nil {
		t.Fatal(err)
	}
	invalidations := 0
	a.OnInvalidate = func(context.Context, string) (func(context.Context) error, error) {
		invalidations++
		return nil, nil
	}
	// Policy change must revoke both grace and current refreshed tokens.
	if _, err := complete(t, a, owner, "policy", enrolled.SubscriberID, &admission.CallPolicy{Incoming: true, AllowUnknown: true}); err != nil {
		t.Fatal(err)
	}
	if invalidations != 1 {
		t.Fatalf("policy did not invalidate: got %d", invalidations)
	}
	for _, tok := range []string{enrolled.AccessToken, refreshed.AccessToken} {
		if _, err := a.VerifyToken(context.Background(), tok, nil); err == nil {
			t.Fatal("stale token survived policy change")
		}
	}
	// Fresh "access" followed by refresh, then "access" takeover clears both tokens.
	acc1, err := complete(t, a, owner, "access", enrolled.SubscriberID, nil)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(2 * time.Millisecond)
	ref2, err := complete(t, a, owner, "refresh", enrolled.SubscriberID, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := complete(t, a, owner, "access", enrolled.SubscriberID, nil); err != nil {
		t.Fatal(err)
	}
	if invalidations != 3 {
		t.Fatalf("expected 3 invalidations (policy + 2 access), got %d", invalidations)
	}
	for _, tok := range []string{acc1.AccessToken, ref2.AccessToken} {
		if _, err := a.VerifyToken(context.Background(), tok, nil); err == nil {
			t.Fatal("stale token survived access takeover")
		}
	}
	// Revoke invalidates and blocks subsequent refresh.
	if _, err := complete(t, a, owner, "revoke", enrolled.SubscriberID, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := complete(t, a, owner, "refresh", enrolled.SubscriberID, nil); !errors.Is(err, admission.ErrDenied) {
		t.Fatalf("revoked subscriber refreshed: %v", err)
	}
}

func TestEndAccessOldTokenDoesNotRetireRefreshedToken(t *testing.T) {
	a, _, _ := fixture(t)
	owner, _ := circuit.NewIdentity()
	enrolled, err := complete(t, a, owner, "enroll", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	oldInfo, err := a.VerifyToken(context.Background(), enrolled.AccessToken, nil)
	if err != nil {
		t.Fatal(err)
	}
	oldP := oldInfo.Extra["comlink"].(Principal)

	time.Sleep(2 * time.Millisecond)
	refreshed, err := complete(t, a, owner, "refresh", enrolled.SubscriberID, nil)
	if err != nil {
		t.Fatal(err)
	}
	newInfo, err := a.VerifyToken(context.Background(), refreshed.AccessToken, nil)
	if err != nil {
		t.Fatal(err)
	}
	newP := newInfo.Extra["comlink"].(Principal)

	invalidations := 0
	a.OnInvalidate = func(context.Context, string) (func(context.Context) error, error) {
		invalidations++
		return nil, nil
	}
	if err := a.EndAccess(context.Background(), oldP); err != nil {
		t.Fatal(err)
	}
	if invalidations != 0 {
		t.Fatalf("old token EndAccess invalidated refreshed session: %d", invalidations)
	}
	if _, err := a.VerifyToken(context.Background(), enrolled.AccessToken, nil); err == nil {
		t.Fatal("old token still valid after EndAccess")
	}
	if _, err := a.VerifyToken(context.Background(), refreshed.AccessToken, nil); err != nil {
		t.Fatalf("refreshed token rejected after old token EndAccess: %v", err)
	}
	// Ending the current newest token must invalidate the session.
	if err := a.EndAccess(context.Background(), newP); err != nil {
		t.Fatal(err)
	}
	if invalidations != 1 {
		t.Fatalf("newest token EndAccess did not invalidate: %d", invalidations)
	}
	if _, err := a.VerifyToken(context.Background(), refreshed.AccessToken, nil); err == nil {
		t.Fatal("newest token still valid after EndAccess")
	}
}
