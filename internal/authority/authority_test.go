package authority

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/WillBeebe/comlink/internal/admission"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/WillBeebe/nexum/v3/circuit"
)

func fixture(t *testing.T) (*Authority, Config, string) {
	t.Helper()
	issuer, _ := circuit.NewIdentity()
	cfg := Config{Issuer: issuer, Prefix: "comlink1", Audience: "https://api.example.invalid/mcp", MaxSubscribers: 20}
	dir := filepath.Join(t.TempDir(), "authority")
	a, err := Open(dir, cfg, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close() })
	return a, cfg, dir
}
func complete(t *testing.T, a *Authority, owner circuit.Identity, purpose, id string, policy *admission.CallPolicy) (admission.Enrollment, error) {
	t.Helper()
	r, err := admission.Request(owner, purpose, id, a.Audience(), policy, time.Now())
	if err != nil {
		return admission.Enrollment{}, err
	}
	c, err := a.Challenge(context.Background(), r)
	if err != nil {
		return admission.Enrollment{}, err
	}
	proof, err := admission.Approve(owner, c, a.Audience(), a.Roots(), time.Now())
	if err != nil {
		return admission.Enrollment{}, err
	}
	return a.Complete(context.Background(), proof)
}
func TestEnrollmentStableNumbersIndividualAccessAndRestart(t *testing.T) {
	a, cfg, dir := fixture(t)
	alice, _ := circuit.NewIdentity()
	bob, _ := circuit.NewIdentity()
	first, err := complete(t, a, alice, "enroll", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	second, err := complete(t, a, bob, "enroll", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if first.SubscriberID == second.SubscriberID || first.Credential.Number == second.Credential.Number || first.Policy.Incoming {
		t.Fatal("allocation or default opt-in")
	}
	oldToken := first.AccessToken
	again, err := complete(t, a, alice, "enroll", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if again.SubscriberID != first.SubscriberID || again.Credential.Number != first.Credential.Number || again.Binding.Revision != 1 {
		t.Fatal("retry changed allocation")
	}
	if _, err = a.VerifyToken(context.Background(), oldToken, nil); err == nil {
		t.Fatal("old access survived fresh owner access")
	}
	if _, err = a.VerifyToken(context.Background(), again.AccessToken, nil); err != nil {
		t.Fatal(err)
	}
	if err = a.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(dir, cfg, false)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if _, err = reopened.VerifyToken(context.Background(), again.AccessToken, nil); err == nil {
		t.Fatal("RAM token survived restart")
	}
	restored, err := complete(t, reopened, alice, "enroll", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if restored.SubscriberID != first.SubscriberID || restored.Credential.Number != first.Credential.Number {
		t.Fatal("restart lost owner allocation")
	}
	// Durable records contain no private endpoint key or bearer token.
	raw, err := os.ReadFile(filepath.Join(dir, "admission.db"))
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range [][]byte{alice.Signing, alice.Encryption, []byte(restored.AccessToken)} {
		if len(secret) > 0 && contains(raw, secret) {
			t.Fatal("private data persisted")
		}
	}
}
func contains(b, s []byte) bool {
	for i := 0; i+len(s) <= len(b); i++ {
		match := true
		for j := range s {
			if b[i+j] != s[j] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}
func TestOwnerPoliciesRevocationAndSuspension(t *testing.T) {
	a, cfg, dir := fixture(t)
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
	info, _ := a.VerifyToken(context.Background(), ea.AccessToken, nil)
	p := info.Extra["comlink"].(Principal)
	dial := func() error {
		return a.UsePeer(context.Background(), p, eb.Credential.Number, func(s Subscriber) error { return a.AdmitPeer(context.Background(), s, eb.Credential.Number) })
	}
	if dial() == nil {
		t.Fatal("default recipient rang")
	}
	invalidations := 0
	a.OnInvalidate = func(context.Context, string) (func(context.Context) error, error) { invalidations++; return nil, nil }
	eb, err = complete(t, a, bob, "policy", eb.SubscriberID, &admission.CallPolicy{Incoming: true, Allowed: []string{ea.Credential.Number}})
	if err != nil {
		t.Fatal(err)
	}
	if err = dial(); err != nil {
		t.Fatal(err)
	}
	eb, err = complete(t, a, bob, "policy", eb.SubscriberID, &admission.CallPolicy{Incoming: true, AllowUnknown: true, Blocked: []string{ea.Credential.Number}})
	if err != nil {
		t.Fatal(err)
	}
	if dial() == nil {
		t.Fatal("blocked caller rang")
	}
	if invalidations != 2 {
		t.Fatal("policy did not invalidate sessions")
	}
	revoked, err := complete(t, a, bob, "revoke", eb.SubscriberID, nil)
	if err != nil || !revoked.Revoked {
		t.Fatal("revocation", err)
	}
	if _, err = a.VerifyToken(context.Background(), eb.AccessToken, nil); err == nil {
		t.Fatal("revoked token accepted")
	}
	if _, err = complete(t, a, bob, "enroll", "", nil); err == nil {
		t.Fatal("revoked owner reenrolled")
	}
	suspended, err := complete(t, a, cfg.Issuer, "suspend", ea.SubscriberID, nil)
	if err != nil || !suspended.Revoked {
		t.Fatal("operator suspension", err)
	}
	if err = a.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(dir, cfg, false)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if _, err = complete(t, reopened, bob, "enroll", "", nil); err == nil {
		t.Fatal("revocation lost after restart")
	}
}
func TestChallengeForgeryReplayAndAuthorityScope(t *testing.T) {
	a, _, _ := fixture(t)
	owner, _ := circuit.NewIdentity()
	request, _ := admission.Request(owner, "enroll", "", a.Audience(), nil, time.Now())
	challenge, err := a.Challenge(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	bytes, _ := json.Marshal(challenge)
	for _, change := range []func(*admission.Challenge){
		func(c *admission.Challenge) { c.Audience = "https://other.invalid/mcp" },
		func(c *admission.Challenge) { c.Purpose = "suspend" },
		func(c *admission.Challenge) { c.SubscriberID = circuit.RandomID() },
		func(c *admission.Challenge) { c.Binding.Subject.Namespace = "family.member/v1" },
		func(c *admission.Challenge) { c.Credential.Number = "comlink2" + c.Credential.Number[8:] },
		func(c *admission.Challenge) { c.ExpiresAt = time.Now().Add(time.Hour) },
	} {
		var candidate admission.Challenge
		_ = json.Unmarshal(bytes, &candidate)
		change(&candidate)
		if _, err = admission.Approve(owner, candidate, a.Audience(), a.Roots(), time.Now()); err == nil {
			t.Fatal("altered challenge signed")
		}
	}
	proof, err := admission.Approve(owner, challenge, a.Audience(), a.Roots(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	wrong := proof
	wrong.OwnerSignature = make([]byte, 64)
	if _, err = a.Complete(context.Background(), wrong); err == nil {
		t.Fatal("forged proof accepted")
	}
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _, e := a.Complete(context.Background(), proof); results <- e }()
	}
	wg.Wait()
	close(results)
	successes := 0
	for e := range results {
		if e == nil {
			successes++
		}
	}
	if successes != 1 {
		t.Fatal("proof not one-time", successes)
	}
	request.Audience = "https://other.invalid/mcp"
	if _, err = a.Challenge(context.Background(), request); err == nil {
		t.Fatal("wrong-audience request accepted")
	}
	if _, err = admission.Approve(owner, challenge, a.Audience(), a.Roots(), time.Now().Add(2*time.Minute)); err == nil {
		t.Fatal("expired challenge signed")
	}
}
func TestAdmissionBoundsAndMissingState(t *testing.T) {
	a, cfg, dir := fixture(t)
	a.cfg.MaxSubscribers = 1
	owner, _ := circuit.NewIdentity()
	if _, err := complete(t, a, owner, "enroll", "", nil); err != nil {
		t.Fatal(err)
	}
	other, _ := circuit.NewIdentity()
	if _, err := complete(t, a, other, "enroll", "", nil); !errors.Is(err, admission.ErrCapacity) {
		t.Fatal("subscriber cap", err)
	}
	if _, err := Open(filepath.Join(t.TempDir(), "missing"), cfg, false); err == nil {
		t.Fatal("missing authority silently recreated")
	}
	different, _ := circuit.NewIdentity()
	cfg.Issuer = different
	if _, err := Open(dir, cfg, false); err == nil {
		t.Fatal("authority state rebound to different issuer")
	}
}

func TestStaleOwnerOperationAndExpiredAccessCleanup(t *testing.T) {
	a, _, _ := fixture(t)
	owner, _ := circuit.NewIdentity()
	enrolled, err := complete(t, a, owner, "enroll", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	request, _ := admission.Request(owner, "policy", enrolled.SubscriberID, a.Audience(), &admission.CallPolicy{Incoming: true, AllowUnknown: true}, time.Now())
	challenge, err := a.Challenge(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := admission.Approve(owner, challenge, a.Audience(), a.Roots(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	latest, err := complete(t, a, owner, "policy", enrolled.SubscriberID, &admission.CallPolicy{Incoming: false})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = a.Complete(context.Background(), proof); err == nil {
		t.Fatal("stale policy overwrote later owner decision")
	}
	info, err := a.VerifyToken(context.Background(), latest.AccessToken, nil)
	if err != nil {
		t.Fatal(err)
	}
	p := info.Extra["comlink"].(Principal)
	// Expiry must not prune away the cleanup handle before its timer can close
	// established sessions. A later fresh token must survive that old timer.
	p.ExpiresAt = time.Now().Add(-time.Second)
	a.tokens[p.Hash] = p
	a.prune(time.Now())
	if _, err = a.VerifyToken(context.Background(), latest.AccessToken, nil); err == nil {
		t.Fatal("expired token accepted")
	}
	cleanup := 0
	a.OnInvalidate = func(context.Context, string) (func(context.Context) error, error) {
		cleanup++
		return func(ctx context.Context) error { return a.Synchronize(ctx, func() error { return nil }) }, nil
	}
	if err = a.EndAccess(context.Background(), p); err != nil || cleanup != 1 {
		t.Fatal("expired session not cleaned", err, cleanup)
	}
	fresh, err := complete(t, a, owner, "access", latest.SubscriberID, nil)
	if err != nil {
		t.Fatal(err)
	}
	before := cleanup
	if err = a.EndAccess(context.Background(), p); err != nil || cleanup != before {
		t.Fatal("old expiry retired newer access")
	}
	if _, err = a.VerifyToken(context.Background(), fresh.AccessToken, nil); err != nil {
		t.Fatal(err)
	}
}

func TestPruneRetiresStaleExpiredTokensAndRecoversCapacity(t *testing.T) {
	issuer, _ := circuit.NewIdentity()
	cfg := Config{Issuer: issuer, Prefix: "comlink1", Audience: "https://api.example.invalid/mcp", MaxSubscribers: 2}
	a, err := Open(filepath.Join(t.TempDir(), "authority"), cfg, true)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()

	alice, _ := circuit.NewIdentity()
	bob, _ := circuit.NewIdentity()
	ea, err := complete(t, a, alice, "enroll", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := complete(t, a, bob, "enroll", "", nil); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	a.mu.Lock()
	for i := range MaxSubscribersCapForTest(a) {
		hash := fmt.Sprintf("stale-%d", i)
		a.tokens[hash] = Principal{Hash: hash, SubscriberID: ea.SubscriberID, Generation: 1, ExpiresAt: now.Add(-2 * time.Minute)}
	}
	a.prune(now)
	remaining := len(a.tokens)
	a.mu.Unlock()
	if remaining != 2 {
		t.Fatalf("stale expired tokens were not pruned: remaining=%d", remaining)
	}

	// Fill remaining token slots with recently-expired tokens (within 30s grace window)
	// and verify Complete reclaims expired capacity rather than returning admission.ErrCapacity.
	a.mu.Lock()
	for i := 0; len(a.tokens) < a.cfg.MaxSubscribers*4; i++ {
		hash := fmt.Sprintf("recent-exp-%d", i)
		a.tokens[hash] = Principal{Hash: hash, SubscriberID: ea.SubscriberID, Generation: 1, ExpiresAt: now.Add(-2 * time.Second)}
	}
	a.mu.Unlock()
	if _, err := complete(t, a, alice, "access", ea.SubscriberID, nil); err != nil {
		t.Fatalf("expired tokens exhausted capacity: %v", err)
	}
}

func MaxSubscribersCapForTest(a *Authority) int { return a.cfg.MaxSubscribers * 4 }

func TestRenewBindingOnlyNearExpiry(t *testing.T) {
	a, cfg, _ := fixture(t)
	owner, _ := circuit.NewIdentity()
	enrolled, err := complete(t, a, owner, "enroll", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	// Seed an authentic, nearly expired initial binding to exercise renewal
	// without changing process clocks or waiting a day.
	b := enrolled.Binding
	b.At = time.Now().UTC().Add(-admission.BindingTTL + 5*time.Minute)
	b.ExpiresAt = b.At.Add(admission.BindingTTL)
	b.Signatures = nil
	b, err = b.Countersign(cfg.Issuer)
	if err != nil {
		t.Fatal(err)
	}
	b, err = b.Countersign(owner)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(b)
	if _, err = a.db.Exec(`UPDATE nex_identity_bindings SET head_hash=?,record=? WHERE binding_id=? AND revision=1`, b.Hash(), raw, b.ID); err != nil {
		t.Fatal(err)
	}
	renewed, err := complete(t, a, owner, "access", enrolled.SubscriberID, nil)
	if err != nil {
		t.Fatal(err)
	}
	if renewed.Binding.Revision != 2 || renewed.Binding.Previous != b.Hash() {
		t.Fatal("expiring binding not renewed")
	}
	again, err := complete(t, a, owner, "access", enrolled.SubscriberID, nil)
	if err != nil {
		t.Fatal(err)
	}
	if again.Binding.Hash() != renewed.Binding.Hash() {
		t.Fatal("fresh access grew binding history")
	}
}

func TestAuthorityExclusiveProcessLock(t *testing.T) {
	a, cfg, dir := fixture(t)
	if other, err := Open(dir, cfg, false); err == nil {
		other.Close()
		t.Fatal("second authority opened live store")
	}
	if other, err := Open(dir, cfg, true); err == nil {
		other.Close()
		t.Fatal("initializer opened live store")
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(dir, cfg, false)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if _, err = os.Stat(filepath.Join(dir, "admission.lock")); err != nil {
		t.Fatal("lock inode removed", err)
	}
}

func TestConfiguredCapacityAboveTenThousandReopensExistingAuthority(t *testing.T) {
	a, cfg, dir := fixture(t)
	a.Close()
	cfg.MaxSubscribers = 20000
	reopened, err := Open(dir, cfg, false)
	if err != nil {
		t.Fatal(err)
	}
	reopened.Close()
	cfg.MaxSubscribers = 1000001
	if unexpected, err := Open(dir, cfg, false); err == nil {
		unexpected.Close()
		t.Fatal("unbounded capacity accepted")
	}
}

func TestQueuedChallengeDoesNotBlockExistingTokenVerification(t *testing.T) {
	a, _, _ := fixture(t)
	owner, _ := circuit.NewIdentity()
	enrollment, err := complete(t, a, owner, "enroll", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	connection, err := a.db.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	newcomer, _ := circuit.NewIdentity()
	request, err := admission.Request(newcomer, "enroll", "", a.Audience(), nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	challengeDone := make(chan struct{})
	before := a.db.Stats().WaitCount
	go func() { defer close(challengeDone); _, _ = a.Challenge(ctx, request) }()
	deadline := time.Now().Add(time.Second)
	for a.db.Stats().WaitCount == before && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if a.db.Stats().WaitCount == before {
		t.Fatal("challenge did not reach occupied database")
	}
	verified := make(chan error, 1)
	go func() { _, err := a.VerifyToken(context.Background(), enrollment.AccessToken, nil); verified <- err }()
	select {
	case err := <-verified:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		cancel()
		connection.Close()
		<-challengeDone
		<-verified
		t.Fatal("queued challenge blocked an unrelated live token")
	}
	cancel()
	connection.Close()
	<-challengeDone
}

func TestConcurrentChallengeBuildersRetainGlobalCapacity(t *testing.T) {
	a, _, _ := fixture(t)
	owners := make([]circuit.Identity, 300)
	for i := range owners {
		var err error
		owners[i], err = circuit.NewIdentity()
		if err != nil {
			t.Fatal(err)
		}
	}
	// Generate identities before the bounded concurrent phase, and sign each
	// request after the barrier so setup cannot consume its freshness window.
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	results := make(chan error, len(owners))
	start := make(chan struct{})
	for _, owner := range owners {
		go func() {
			<-start
			request, err := admission.Request(owner, "enroll", "", a.Audience(), nil, time.Now())
			if err == nil {
				_, err = a.Challenge(ctx, request)
			}
			results <- err
		}()
	}
	close(start)
	accepted := 0
	for range 300 {
		err := <-results
		if err == nil {
			accepted++
		} else if !errors.Is(err, admission.ErrCapacity) {
			t.Fatal(err)
		}
	}
	if accepted != 256 {
		t.Fatalf("challenge cap changed: %d", accepted)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.challengeBuilding != 0 || len(a.challenges) != 256 {
		t.Fatal("builder reservation leaked or exceeded capacity")
	}
}

func TestOwnerRateBucketsCoverConfiguredFleetAndStayBounded(t *testing.T) {
	issuer, _ := circuit.NewIdentity()
	cfg := Config{Issuer: issuer, Prefix: "comlink1", Audience: "https://api.example.invalid/mcp", MaxSubscribers: 5000}
	a, err := Open(filepath.Join(t.TempDir(), "authority"), cfg, true)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	now := time.Now()
	for i := range 2048 {
		a.rates[fmt.Sprintf("recent-owner-%d", i)] = ownerRate{at: now, count: 1}
	}
	owner, _ := circuit.NewIdentity()
	if _, err := complete(t, a, owner, "enroll", "", nil); err != nil {
		t.Fatalf("configured fleet hit old recent-owner ceiling: %v", err)
	}
	public, _ := owner.Public()
	a.rates[public.ID()] = ownerRate{at: now, count: 30}
	if _, err := complete(t, a, owner, "access", "", nil); !errors.Is(err, admission.ErrCapacity) {
		t.Fatalf("per-owner rate limit changed: %v", err)
	}
	for i := 2048; len(a.rates) < cfg.MaxSubscribers; i++ {
		a.rates[fmt.Sprintf("recent-owner-%d", i)] = ownerRate{at: now, count: 1}
	}
	other, _ := circuit.NewIdentity()
	if _, err := complete(t, a, other, "enroll", "", nil); !errors.Is(err, admission.ErrCapacity) {
		t.Fatalf("recent-owner storage bound absent: %v", err)
	}
	for id := range a.rates {
		a.rates[id] = ownerRate{at: now.Add(-2 * time.Minute), count: 1}
	}
	if _, err := complete(t, a, other, "enroll", "", nil); err != nil {
		t.Fatalf("expired rate buckets did not retire: %v", err)
	}
	if len(a.rates) != 1 {
		t.Fatalf("retained expired buckets: %d", len(a.rates))
	}
}

func TestRevokeAfterBindingExpiryAndRejectPartialDraft(t *testing.T) {
	a, cfg, _ := fixture(t)
	owner, _ := circuit.NewIdentity()
	enrolled, err := complete(t, a, owner, "enroll", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	// Seed an authentic but already-expired binding revision 1, matching W12 identity rules.
	b := enrolled.Binding
	b.At = time.Now().UTC().Add(-2 * admission.BindingTTL)
	b.ExpiresAt = b.At.Add(admission.BindingTTL)
	b.Signatures = nil
	b, err = b.Countersign(cfg.Issuer)
	if err != nil {
		t.Fatal(err)
	}
	b, err = b.Countersign(owner)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(b)
	if _, err = a.db.Exec(`UPDATE nex_identity_bindings SET head_hash=?,record=? WHERE binding_id=? AND revision=1`, b.Hash(), raw, b.ID); err != nil {
		t.Fatal(err)
	}
	// Revoking an expired subscriber must succeed and preserve original ExpiresAt.
	revoked, err := complete(t, a, owner, "revoke", enrolled.SubscriberID, nil)
	if err != nil || !revoked.Revoked || revoked.Binding.Status != "revoked" || !revoked.Binding.ExpiresAt.Equal(b.ExpiresAt) {
		t.Fatalf("revoke after expiry failed: %+v err=%v", revoked, err)
	}

	// Completing enrollment with a missing binding signature (partial BindingDraft) must fail closed.
	other, _ := circuit.NewIdentity()
	req, err := admission.Request(other, "enroll", "", a.Audience(), nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	chal, err := a.Challenge(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := admission.Approve(other, chal, a.Audience(), a.Roots(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	proof.BindingSignature = nil
	if _, err = a.Complete(context.Background(), proof); !errors.Is(err, admission.ErrDenied) {
		t.Fatalf("partial BindingDraft completed enrollment: %v", err)
	}
}
