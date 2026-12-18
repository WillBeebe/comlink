package admission_test

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/WillBeebe/comlink/admission"
	"github.com/WillBeebe/nexum/v3/circuit"
	"github.com/WillBeebe/nexum/v3/identity"
)

const testAudience = "https://exchange.example.invalid/mcp"

var testBaseNow = time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)

func deterministicIdentity(t *testing.T, label string) (circuit.Identity, circuit.Public) {
	t.Helper()
	signSeed := sha256.Sum256([]byte(label + "/signing"))
	encSeed := sha256.Sum256([]byte(label + "/encryption"))
	encKey, err := ecdh.X25519().NewPrivateKey(encSeed[:])
	if err != nil {
		t.Fatalf("X25519 key for %q: %v", label, err)
	}
	id := circuit.Identity{
		Signing:    ed25519.NewKeyFromSeed(signSeed[:]),
		Encryption: encKey.Bytes(),
	}
	pub, err := id.Public()
	if err != nil {
		t.Fatalf("Public(%q): %v", label, err)
	}
	return id, pub
}

func deterministicHexID(seed byte) string {
	return strings.Repeat(fmt.Sprintf("%02x", seed), 32)
}

func deterministicNumber(prefix string, fill byte) string {
	if len(prefix) != 8 {
		panic("prefix must be 8 characters")
	}
	const alphabet = "0123456789abcdefghijklmnopqrstuvwxyz"
	return prefix + strings.Repeat(string(alphabet[int(fill)%len(alphabet)]), 120)
}

type challengeFixture struct {
	issuer     circuit.Identity
	issuerPub  circuit.Public
	owner      circuit.Identity
	ownerPub   circuit.Public
	other      circuit.Identity
	otherPub   circuit.Public
	roots      map[string]string
	cred       circuit.Credential
	endpoint   identity.Endpoint
	subID      string
	now        time.Time
	enrollChal admission.Challenge
}

func newChallengeFixture(t *testing.T) challengeFixture {
	t.Helper()
	issuer, issuerPub := deterministicIdentity(t, "admission-test/issuer")
	owner, ownerPub := deterministicIdentity(t, "admission-test/owner")
	other, otherPub := deterministicIdentity(t, "admission-test/other")

	const prefix = "comlink1"
	roots := map[string]string{
		prefix: base64.StdEncoding.EncodeToString(issuerPub.Signing),
	}
	num := deterministicNumber(prefix, 7)
	cred, err := circuit.Mint(issuer, num, ownerPub)
	if err != nil {
		t.Fatalf("circuit.Mint: %v", err)
	}
	ep, err := identity.FromComlink(cred, roots)
	if err != nil {
		t.Fatalf("identity.FromComlink: %v", err)
	}
	subID := deterministicHexID(0xab)
	now := testBaseNow

	f := challengeFixture{
		issuer:    issuer,
		issuerPub: issuerPub,
		owner:     owner,
		ownerPub:  ownerPub,
		other:     other,
		otherPub:  otherPub,
		roots:     roots,
		cred:      cred,
		endpoint:  ep,
		subID:     subID,
		now:       now,
	}
	f.enrollChal = f.makeBindingChallenge(t, "enroll", now, 1, "")
	return f
}

func (f challengeFixture) signChallenge(c admission.Challenge) admission.Challenge {
	c.Signature = ed25519.Sign(f.issuer.Signing, admission.Wire("challenge", c.Unsigned()))
	return c
}

func (f challengeFixture) makeDraft(t *testing.T, at time.Time, countersignOwner bool) identity.BindingDraft {
	t.Helper()
	subject := identity.Reference{
		Namespace: admission.SubjectNamespace,
		Authority: f.issuerPub.ID(),
		ID:        f.subID,
	}
	draft, err := identity.Draft(f.issuerPub, subject, testAudience, []identity.Endpoint{f.endpoint}, at, admission.BindingTTL)
	if err != nil {
		t.Fatalf("identity.Draft: %v", err)
	}
	draft, err = draft.Countersign(f.issuer)
	if err != nil {
		t.Fatalf("draft.Countersign(issuer): %v", err)
	}
	if countersignOwner {
		draft, err = draft.Countersign(f.owner)
		if err != nil {
			t.Fatalf("draft.Countersign(owner): %v", err)
		}
	}
	return draft
}

func (f challengeFixture) makeBindingChallenge(t *testing.T, purpose string, draftAt time.Time, revision int64, prevHash string) admission.Challenge {
	t.Helper()
	var draft identity.BindingDraft
	if revision == 1 {
		draft = f.makeDraft(t, draftAt, false)
	} else {
		rev1 := f.makeDraft(t, draftAt.Add(-admission.BindingTTL+time.Hour), true)
		verified, err := rev1.VerifiedActive()
		if err != nil {
			t.Fatalf("rev1.VerifiedActive: %v", err)
		}
		draft, err = identity.RotationDraft(verified, []identity.Endpoint{f.endpoint}, draftAt, admission.BindingTTL)
		if err != nil {
			t.Fatalf("identity.RotationDraft: %v", err)
		}
		if prevHash != "" {
			draft.Previous = prevHash
		}
		draft, err = draft.Countersign(f.issuer)
		if err != nil {
			t.Fatalf("rotation Countersign(issuer): %v", err)
		}
	}

	c := admission.Challenge{
		Version:      1,
		Generation:   1,
		ID:           deterministicHexID(0xcd),
		Purpose:      purpose,
		Audience:     testAudience,
		Owner:        f.ownerPub,
		SubscriberID: f.subID,
		Credential:   f.cred,
		Binding:      &draft,
		Issuer:       f.issuerPub,
		At:           f.now,
		ExpiresAt:    f.now.Add(admission.ChallengeTTL),
	}
	return f.signChallenge(c)
}

func (f challengeFixture) makeControlChallenge(purpose string, policy *admission.CallPolicy) admission.Challenge {
	ownerPub := f.ownerPub
	if purpose == "suspend" {
		ownerPub = f.issuerPub
	}
	c := admission.Challenge{
		Version:      1,
		Generation:   1,
		ID:           deterministicHexID(0xef),
		Purpose:      purpose,
		Audience:     testAudience,
		Owner:        ownerPub,
		SubscriberID: f.subID,
		Credential:   f.cred,
		Policy:       policy,
		Issuer:       f.issuerPub,
		At:           f.now,
		ExpiresAt:    f.now.Add(admission.ChallengeTTL),
	}
	return f.signChallenge(c)
}

func TestProtocolConstants(t *testing.T) {
	if admission.SubjectNamespace != "agent.comlink.public/v1" {
		t.Fatalf("SubjectNamespace = %q", admission.SubjectNamespace)
	}
	if admission.Scope != "comlink:connect" {
		t.Fatalf("Scope = %q", admission.Scope)
	}
	if admission.DomainPrefix != "comlink/admission/v1/" {
		t.Fatalf("DomainPrefix = %q", admission.DomainPrefix)
	}
	if admission.ChallengeTTL != time.Minute {
		t.Fatalf("ChallengeTTL = %v", admission.ChallengeTTL)
	}
	if admission.AccessTTL != 15*time.Minute {
		t.Fatalf("AccessTTL = %v", admission.AccessTTL)
	}
	if admission.BindingTTL != 24*time.Hour {
		t.Fatalf("BindingTTL = %v", admission.BindingTTL)
	}
	if admission.MaxPeers != 128 {
		t.Fatalf("MaxPeers = %d", admission.MaxPeers)
	}
	if admission.ErrDenied == nil || admission.ErrCapacity == nil || errors.Is(admission.ErrDenied, admission.ErrCapacity) {
		t.Fatal("sentinel errors must be non-nil and distinct")
	}
}

func TestValidNumber(t *testing.T) {
	cases := []struct {
		name  string
		input string
		want  bool
	}{
		{name: "agent_prime", input: admission.AgentPrime, want: true},
		{name: "all_zeros", input: strings.Repeat("0", 128), want: true},
		{name: "all_nines", input: strings.Repeat("9", 128), want: true},
		{name: "all_a", input: strings.Repeat("a", 128), want: true},
		{name: "all_z", input: strings.Repeat("z", 128), want: true},
		{name: "mixed_base36", input: "comlink1" + strings.Repeat("0123456789abcdefghijklmnopqrstuvwxyz", 3) + "0123456789ab", want: true},
		{name: "empty", input: "", want: false},
		{name: "too_short_127", input: strings.Repeat("a", 127), want: false},
		{name: "too_long_129", input: strings.Repeat("a", 129), want: false},
		{name: "uppercase", input: "A" + strings.Repeat("a", 127), want: false},
		{name: "hyphen", input: "comlink-" + strings.Repeat("a", 120), want: false},
		{name: "underscore", input: "comlink_" + strings.Repeat("a", 120), want: false},
		{name: "space", input: "comlink " + strings.Repeat("a", 120), want: false},
		{name: "non_ascii", input: "é" + strings.Repeat("a", 127), want: false},
		{name: "trailing_newline", input: strings.Repeat("a", 128) + "\n", want: false},
		{name: "newline_within_128", input: strings.Repeat("a", 127) + "\n", want: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := admission.ValidNumber(tc.input); got != tc.want {
				t.Fatalf("ValidNumber(%q) = %v, want %v", tc.input, got, tc.want)
			}
		})
	}
}

func TestValidID(t *testing.T) {
	cases := []struct {
		name  string
		input string
		want  bool
	}{
		{name: "all_zeros", input: strings.Repeat("0", 64), want: true},
		{name: "all_f", input: strings.Repeat("f", 64), want: true},
		{name: "hex_alphabet", input: strings.Repeat("0123456789abcdef", 4), want: true},
		{name: "empty", input: "", want: false},
		{name: "too_short_63", input: strings.Repeat("0", 63), want: false},
		{name: "too_long_65", input: strings.Repeat("0", 65), want: false},
		{name: "uppercase_hex", input: "A" + strings.Repeat("0", 63), want: false},
		{name: "non_hex_g", input: "g" + strings.Repeat("0", 63), want: false},
		{name: "hyphen", input: "-" + strings.Repeat("0", 63), want: false},
		{name: "trailing_newline", input: strings.Repeat("0", 64) + "\n", want: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := admission.ValidID(tc.input); got != tc.want {
				t.Fatalf("ValidID(%q) = %v, want %v", tc.input, got, tc.want)
			}
		})
	}
}

func TestCallPolicyValid(t *testing.T) {
	n1 := deterministicNumber("comlink1", 1)
	n2 := deterministicNumber("comlink1", 2)

	maxList := make([]string, admission.MaxPeers)
	for i := range maxList {
		maxList[i] = fmt.Sprintf("peer%04d%s", i, strings.Repeat("0", 120))
	}
	overList := append(slices.Clone(maxList), deterministicNumber("comlink2", 0))

	cases := []struct {
		name   string
		policy admission.CallPolicy
		want   bool
	}{
		{name: "zero_value", policy: admission.CallPolicy{}, want: true},
		{name: "valid_lists", policy: admission.CallPolicy{Incoming: true, Allowed: []string{n1}, Blocked: []string{n2}}, want: true},
		{name: "same_number_in_allowed_and_blocked", policy: admission.CallPolicy{Incoming: true, Allowed: []string{n1}, Blocked: []string{n1}}, want: true},
		{name: "max_peers_boundary", policy: admission.CallPolicy{Allowed: maxList, Blocked: slices.Clone(maxList)}, want: true},
		{name: "allowed_exceeds_max_peers", policy: admission.CallPolicy{Allowed: overList}, want: false},
		{name: "blocked_exceeds_max_peers", policy: admission.CallPolicy{Blocked: overList}, want: false},
		{name: "invalid_allowed_number", policy: admission.CallPolicy{Allowed: []string{"short"}}, want: false},
		{name: "invalid_blocked_number", policy: admission.CallPolicy{Blocked: []string{"short"}}, want: false},
		{name: "duplicate_allowed", policy: admission.CallPolicy{Allowed: []string{n1, n1}}, want: false},
		{name: "duplicate_blocked", policy: admission.CallPolicy{Blocked: []string{n2, n2}}, want: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.policy.Valid(); got != tc.want {
				t.Fatalf("Valid() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestCallPolicyAccepts(t *testing.T) {
	allowedNum := deterministicNumber("comlink1", 1)
	blockedNum := deterministicNumber("comlink1", 2)
	unknownNum := deterministicNumber("comlink1", 3)

	cases := []struct {
		name   string
		policy admission.CallPolicy
		caller string
		want   bool
	}{
		{
			name:   "incoming_false_rejects_allowed",
			policy: admission.CallPolicy{Incoming: false, AllowUnknown: true, Allowed: []string{allowedNum}},
			caller: allowedNum,
			want:   false,
		},
		{
			name:   "blocked_overrides_allow_unknown",
			policy: admission.CallPolicy{Incoming: true, AllowUnknown: true, Blocked: []string{blockedNum}},
			caller: blockedNum,
			want:   false,
		},
		{
			name:   "blocked_overrides_allowed",
			policy: admission.CallPolicy{Incoming: true, Allowed: []string{allowedNum}, Blocked: []string{allowedNum}},
			caller: allowedNum,
			want:   false,
		},
		{
			name:   "allow_unknown_accepts_unlisted",
			policy: admission.CallPolicy{Incoming: true, AllowUnknown: true, Blocked: []string{blockedNum}},
			caller: unknownNum,
			want:   true,
		},
		{
			name:   "allowlist_accepts_allowed",
			policy: admission.CallPolicy{Incoming: true, AllowUnknown: false, Allowed: []string{allowedNum}},
			caller: allowedNum,
			want:   true,
		},
		{
			name:   "allowlist_rejects_unknown",
			policy: admission.CallPolicy{Incoming: true, AllowUnknown: false, Allowed: []string{allowedNum}},
			caller: unknownNum,
			want:   false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.policy.Accepts(tc.caller); got != tc.want {
				t.Fatalf("Accepts(%q) = %v, want %v", tc.caller, got, tc.want)
			}
		})
	}
}

func TestCallPolicyCanonical(t *testing.T) {
	nA := deterministicNumber("comlinka", 1)
	nB := deterministicNumber("comlinkb", 1)
	nC := deterministicNumber("comlinkc", 1)
	nD := deterministicNumber("comlinkd", 1)

	orig := admission.CallPolicy{
		Incoming:     true,
		AllowUnknown: true,
		Allowed:      []string{nC, nA},
		Blocked:      []string{nD, nB},
	}
	canon := orig.Canonical()

	if !canon.Incoming || !canon.AllowUnknown {
		t.Fatal("Canonical() dropped boolean flags")
	}
	if !slices.Equal(canon.Allowed, []string{nA, nC}) {
		t.Fatalf("Canonical().Allowed = %v, want sorted [%s, %s]", canon.Allowed, nA, nC)
	}
	if !slices.Equal(canon.Blocked, []string{nB, nD}) {
		t.Fatalf("Canonical().Blocked = %v, want sorted [%s, %s]", canon.Blocked, nB, nD)
	}

	// Verify receiver slices were not mutated and returned slices do not alias receiver.
	if !slices.Equal(orig.Allowed, []string{nC, nA}) || !slices.Equal(orig.Blocked, []string{nD, nB}) {
		t.Fatal("Canonical() mutated original slices")
	}
	canon.Allowed[0] = "mutated"
	canon.Blocked[0] = "mutated"
	if orig.Allowed[0] != nC || orig.Blocked[0] != nD {
		t.Fatal("Canonical() shares backing array with original policy")
	}

	emptyCanon := (admission.CallPolicy{}).Canonical()
	if emptyCanon.Allowed == nil || emptyCanon.Blocked == nil || len(emptyCanon.Allowed) != 0 || len(emptyCanon.Blocked) != 0 || !emptyCanon.Valid() {
		t.Fatalf("Canonical() on zero policy = %+v, want valid non-nil empty slices", emptyCanon)
	}
}

func TestWire(t *testing.T) {
	payload := struct {
		A string `json:"a"`
		B int    `json:"b"`
	}{A: "hello", B: 42}

	got := admission.Wire("challenge", payload)
	want := append([]byte(admission.DomainPrefix+"challenge\x00"), []byte(`{"a":"hello","b":42}`)...)
	if !bytes.Equal(got, want) {
		t.Fatalf("Wire(challenge) = %q, want %q", got, want)
	}

	otherDomain := admission.Wire("request", payload)
	if bytes.Equal(got, otherDomain) {
		t.Fatal("Wire failed domain separation")
	}

	nilWire := admission.Wire("empty", nil)
	if !bytes.Equal(nilWire, []byte(admission.DomainPrefix+"empty\x00null")) {
		t.Fatalf("Wire(empty, nil) = %q", nilWire)
	}
}

func TestRandomIDAndTokenHash(t *testing.T) {
	id1, err := admission.RandomID()
	if err != nil {
		t.Fatalf("RandomID() error: %v", err)
	}
	id2, err := admission.RandomID()
	if err != nil {
		t.Fatalf("RandomID() second error: %v", err)
	}
	if !admission.ValidID(id1) || !admission.ValidID(id2) {
		t.Fatalf("RandomID() returned invalid ID: %q, %q", id1, id2)
	}
	if id1 == id2 {
		t.Fatalf("RandomID() returned duplicate IDs: %q", id1)
	}

	for _, tok := range []string{"", "bearer-token-1", "bearer-token-2"} {
		sum := sha256.Sum256([]byte(tok))
		want := hex.EncodeToString(sum[:])
		got := admission.TokenHash(tok)
		if got != want || !admission.ValidID(got) {
			t.Fatalf("TokenHash(%q) = %q, want %q", tok, got, want)
		}
	}
	if admission.TokenHash("bearer-token-1") == admission.TokenHash("bearer-token-2") {
		t.Fatal("TokenHash collision between distinct inputs")
	}
}

func TestChallengeUnsigned(t *testing.T) {
	f := newChallengeFixture(t)
	origSig := slices.Clone(f.enrollChal.Signature)
	if len(origSig) == 0 {
		t.Fatal("fixture challenge has empty signature")
	}

	unsigned := f.enrollChal.Unsigned()
	if unsigned.Signature != nil {
		t.Fatalf("Unsigned().Signature = %v, want nil", unsigned.Signature)
	}
	if !bytes.Equal(f.enrollChal.Signature, origSig) {
		t.Fatal("Unsigned() mutated original Challenge.Signature")
	}
	if unsigned.ID != f.enrollChal.ID || unsigned.Purpose != f.enrollChal.Purpose || unsigned.Audience != f.enrollChal.Audience || unsigned.SubscriberID != f.enrollChal.SubscriberID {
		t.Fatal("Unsigned() modified non-signature challenge fields")
	}
}

func TestRequestAndChallengeRequestValid(t *testing.T) {
	_, err := admission.Request(circuit.Identity{}, "enroll", "", testAudience, nil, testBaseNow)
	if !errors.Is(err, admission.ErrDenied) {
		t.Fatalf("Request(empty identity) error = %v, want ErrDenied", err)
	}
	if _, err := admission.Request(circuit.Identity{Signing: []byte("bad"), Encryption: []byte("bad")}, "enroll", "", testAudience, nil, testBaseNow); !errors.Is(err, admission.ErrDenied) {
		t.Fatalf("Request(malformed identity) error = %v, want ErrDenied", err)
	}

	owner, ownerPub := deterministicIdentity(t, "admission-test/req-owner")
	est := time.FixedZone("EST", -5*3600)
	localNow := testBaseNow.In(est)
	policy := &admission.CallPolicy{Incoming: true, Allowed: []string{deterministicNumber("comlink1", 1)}}
	subID := deterministicHexID(0x11)

	req, err := admission.Request(owner, "policy", subID, testAudience, policy, localNow)
	if err != nil {
		t.Fatalf("Request() unexpected error: %v", err)
	}
	if req.Purpose != "policy" || req.SubscriberID != subID || req.Audience != testAudience || req.Owner.ID() != ownerPub.ID() {
		t.Fatalf("Request() populated unexpected fields: %+v", req)
	}
	if !admission.ValidID(req.Nonce) {
		t.Fatalf("Request() Nonce %q is not a valid ID", req.Nonce)
	}
	if req.At.Location() != time.UTC || !req.At.Equal(localNow) {
		t.Fatalf("Request() At = %v (%v), want UTC equivalent of %v", req.At, req.At.Location(), localNow)
	}
	if len(req.Signature) != ed25519.SignatureSize {
		t.Fatalf("Request() Signature length = %d, want %d", len(req.Signature), ed25519.SignatureSize)
	}
	if !req.Valid(testAudience, localNow) {
		t.Fatal("Request().Valid() = false for freshly signed request")
	}
	if len(req.Signature) == 0 {
		t.Fatal("ChallengeRequest.Valid() cleared Signature on receiver")
	}

	unsigned := req
	unsigned.Signature = nil
	if !ed25519.Verify(ownerPub.Signing, admission.Wire("request", unsigned), req.Signature) {
		t.Fatal("Request() signature does not verify against Wire(\"request\", unsigned)")
	}

	// Boundary checks for Valid clock skew: [-30s, +5s].
	signReq := func(r admission.ChallengeRequest) admission.ChallengeRequest {
		r.Signature = nil
		r.Signature = ed25519.Sign(owner.Signing, admission.Wire("request", r))
		return r
	}

	cases := []struct {
		name string
		req  admission.ChallengeRequest
		aud  string
		now  time.Time
		want bool
	}{
		{name: "exact_future_5s", req: req, aud: testAudience, now: req.At.Add(-5 * time.Second), want: true},
		{name: "past_future_5s_plus_1ns", req: req, aud: testAudience, now: req.At.Add(-5*time.Second - time.Nanosecond), want: false},
		{name: "exact_past_30s", req: req, aud: testAudience, now: req.At.Add(30 * time.Second), want: true},
		{name: "past_30s_plus_1ns", req: req, aud: testAudience, now: req.At.Add(30*time.Second + time.Nanosecond), want: false},
		{name: "wrong_audience_call", req: req, aud: "https://other.example.invalid/mcp", now: testBaseNow, want: false},
		{
			name: "invalid_nonce_even_if_signed",
			req: func() admission.ChallengeRequest {
				r := req
				r.Nonce = "not-a-64-hex-nonce"
				return signReq(r)
			}(),
			aud: testAudience, now: testBaseNow, want: false,
		},
		{
			name: "invalid_owner_zero",
			req: func() admission.ChallengeRequest {
				r := req
				r.Owner = circuit.Public{}
				return r
			}(),
			aud: testAudience, now: testBaseNow, want: false,
		},
		{
			name: "invalid_owner_bad_encryption",
			req: func() admission.ChallengeRequest {
				r := req
				r.Owner.Encryption = []byte("short")
				return signReq(r)
			}(),
			aud: testAudience, now: testBaseNow, want: false,
		},
		{
			name: "tampered_purpose_without_resign",
			req: func() admission.ChallengeRequest {
				r := req
				r.Purpose = "revoke"
				return r
			}(),
			aud: testAudience, now: testBaseNow, want: false,
		},
		{
			name: "tampered_audience_without_resign",
			req: func() admission.ChallengeRequest {
				r := req
				r.Audience = "https://other.example.invalid/mcp"
				return r
			}(),
			aud: "https://other.example.invalid/mcp", now: testBaseNow, want: false,
		},
		{
			name: "tampered_signature_bitflip",
			req: func() admission.ChallengeRequest {
				r := req
				r.Signature = slices.Clone(req.Signature)
				r.Signature[0] ^= 0x01
				return r
			}(),
			aud: testAudience, now: testBaseNow, want: false,
		},
		{
			name: "empty_signature",
			req: func() admission.ChallengeRequest {
				r := req
				r.Signature = nil
				return r
			}(),
			aud: testAudience, now: testBaseNow, want: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.req.Valid(tc.aud, tc.now); got != tc.want {
				t.Fatalf("Valid() = %v, want %v", got, tc.want)
			}
		})
	}
}

func assertValidCompletionSignatures(t *testing.T, ownerPub circuit.Public, c admission.Challenge, comp admission.Completion, expectBinding bool) {
	t.Helper()
	if comp.ChallengeID != c.ID {
		t.Fatalf("ChallengeID = %q, want %q", comp.ChallengeID, c.ID)
	}
	if !ed25519.Verify(ownerPub.Signing, admission.Wire("owner-proof", c), comp.OwnerSignature) {
		t.Fatal("OwnerSignature failed verification against Wire(\"owner-proof\", c)")
	}
	if !expectBinding {
		if len(comp.BindingSignature) != 0 {
			t.Fatalf("unexpected BindingSignature for purpose %q", c.Purpose)
		}
		return
	}
	raw, err := c.Binding.SigningBytes()
	if err != nil {
		t.Fatalf("Binding.SigningBytes: %v", err)
	}
	if !ed25519.Verify(ownerPub.Signing, raw, comp.BindingSignature) {
		t.Fatal("BindingSignature failed verification")
	}
	signed, err := c.Binding.WithSignature(ownerPub.ID(), comp.BindingSignature)
	if err != nil {
		t.Fatalf("Binding.WithSignature: %v", err)
	}
	if _, err := signed.VerifiedActive(); err != nil {
		t.Fatalf("signed.VerifiedActive: %v", err)
	}
}

func TestApprovePurposesHappyPaths(t *testing.T) {
	f := newChallengeFixture(t)

	t.Run("enroll_fresh_single_sig", func(t *testing.T) {
		comp, err := admission.Approve(f.owner, f.enrollChal, testAudience, f.roots, f.now)
		if err != nil {
			t.Fatalf("Approve(enroll): %v", err)
		}
		assertValidCompletionSignatures(t, f.ownerPub, f.enrollChal, comp, true)
	})

	t.Run("access_existing_two_sig_binding", func(t *testing.T) {
		// Draft created earlier, already countersigned by both issuer and owner,
		// with > AccessTTL remaining (AccessTTL + 1s).
		draftAt := f.now.Add(-admission.BindingTTL + admission.AccessTTL + time.Second)
		draft := f.makeDraft(t, draftAt, true)
		c := f.enrollChal
		c.Purpose = "access"
		c.Binding = &draft
		c = f.signChallenge(c)

		comp, err := admission.Approve(f.owner, c, testAudience, f.roots, f.now)
		if err != nil {
			t.Fatalf("Approve(access): %v", err)
		}
		assertValidCompletionSignatures(t, f.ownerPub, c, comp, true)
	})

	t.Run("refresh_rotation_revision_two", func(t *testing.T) {
		c := f.makeBindingChallenge(t, "refresh", f.now, 2, "")
		comp, err := admission.Approve(f.owner, c, testAudience, f.roots, f.now)
		if err != nil {
			t.Fatalf("Approve(refresh): %v", err)
		}
		assertValidCompletionSignatures(t, f.ownerPub, c, comp, true)
	})

	t.Run("policy", func(t *testing.T) {
		pol := (&admission.CallPolicy{
			Incoming: true,
			Allowed:  []string{deterministicNumber("comlink1", 9)},
		}).Canonical()
		c := f.makeControlChallenge("policy", &pol)
		comp, err := admission.Approve(f.owner, c, testAudience, f.roots, f.now)
		if err != nil {
			t.Fatalf("Approve(policy): %v", err)
		}
		assertValidCompletionSignatures(t, f.ownerPub, c, comp, false)
	})

	t.Run("revoke", func(t *testing.T) {
		c := f.makeControlChallenge("revoke", nil)
		comp, err := admission.Approve(f.owner, c, testAudience, f.roots, f.now)
		if err != nil {
			t.Fatalf("Approve(revoke): %v", err)
		}
		assertValidCompletionSignatures(t, f.ownerPub, c, comp, false)
	})

	t.Run("suspend_by_issuer", func(t *testing.T) {
		c := f.makeControlChallenge("suspend", nil)
		comp, err := admission.Approve(f.issuer, c, testAudience, f.roots, f.now)
		if err != nil {
			t.Fatalf("Approve(suspend): %v", err)
		}
		assertValidCompletionSignatures(t, f.issuerPub, c, comp, false)
	})
}

func TestApproveHeaderAndTimingRejections(t *testing.T) {
	f := newChallengeFixture(t)
	altIssuer, altIssuerPub := deterministicIdentity(t, "admission-test/alt-issuer")
	const altPrefix = "comlink2"
	bothRoots := map[string]string{
		"comlink1": f.roots["comlink1"],
		altPrefix:  base64.StdEncoding.EncodeToString(altIssuerPub.Signing),
	}

	t.Run("timing_boundaries_valid", func(t *testing.T) {
		if _, err := admission.Approve(f.owner, f.enrollChal, testAudience, f.roots, f.enrollChal.At.Add(-5*time.Second)); err != nil {
			t.Fatalf("Approve at exact +5s skew failed: %v", err)
		}
		if _, err := admission.Approve(f.owner, f.enrollChal, testAudience, f.roots, f.enrollChal.ExpiresAt.Add(-time.Nanosecond)); err != nil {
			t.Fatalf("Approve at 1ns before expiry failed: %v", err)
		}
	})

	cases := []struct {
		name  string
		owner circuit.Identity
		roots map[string]string
		aud   string
		now   time.Time
		chal  func() admission.Challenge
	}{
		{
			name:  "invalid_owner_identity",
			owner: circuit.Identity{},
			roots: f.roots, aud: testAudience, now: f.now,
			chal: func() admission.Challenge { return f.enrollChal },
		},
		{
			name:  "version_0",
			owner: f.owner, roots: f.roots, aud: testAudience, now: f.now,
			chal: func() admission.Challenge {
				c := f.enrollChal
				c.Version = 0
				return f.signChallenge(c)
			},
		},
		{
			name:  "version_2",
			owner: f.owner, roots: f.roots, aud: testAudience, now: f.now,
			chal: func() admission.Challenge {
				c := f.enrollChal
				c.Version = 2
				return f.signChallenge(c)
			},
		},
		{
			name:  "invalid_challenge_id",
			owner: f.owner, roots: f.roots, aud: testAudience, now: f.now,
			chal: func() admission.Challenge {
				c := f.enrollChal
				c.ID = "bad-id"
				return f.signChallenge(c)
			},
		},
		{
			name:  "invalid_subscriber_id",
			owner: f.owner, roots: f.roots, aud: testAudience, now: f.now,
			chal: func() admission.Challenge {
				c := f.makeControlChallenge("revoke", nil)
				c.SubscriberID = "bad-sub"
				return f.signChallenge(c)
			},
		},
		{
			name:  "audience_mismatch",
			owner: f.owner, roots: f.roots, aud: "https://other.example.invalid/mcp", now: f.now,
			chal: func() admission.Challenge { return f.enrollChal },
		},
		{
			name:  "wrong_approving_owner",
			owner: f.other, roots: f.roots, aud: testAudience, now: f.now,
			chal: func() admission.Challenge { return f.enrollChal },
		},
		{
			name:  "invalid_issuer",
			owner: f.owner, roots: f.roots, aud: testAudience, now: f.now,
			chal: func() admission.Challenge {
				c := f.enrollChal
				c.Issuer = circuit.Public{}
				return f.signChallenge(c)
			},
		},
		{
			name:  "unadmitted_credential_empty_roots",
			owner: f.owner, roots: map[string]string{}, aud: testAudience, now: f.now,
			chal: func() admission.Challenge { return f.enrollChal },
		},
		{
			name:  "unadmitted_credential_wrong_root_key",
			owner: f.owner,
			roots: map[string]string{"comlink1": base64.StdEncoding.EncodeToString(altIssuerPub.Signing)},
			aud:   testAudience, now: f.now,
			chal: func() admission.Challenge { return f.enrollChal },
		},
		{
			name:  "credential_mother_differs_from_challenge_issuer",
			owner: f.owner, roots: bothRoots, aud: testAudience, now: f.now,
			chal: func() admission.Challenge {
				c := f.makeControlChallenge("revoke", nil)
				c.Issuer = altIssuerPub
				c.Signature = ed25519.Sign(altIssuer.Signing, admission.Wire("challenge", c.Unsigned()))
				return c
			},
		},
		{
			name:  "challenge_at_beyond_5s_future_skew",
			owner: f.owner, roots: f.roots, aud: testAudience, now: f.enrollChal.At.Add(-5*time.Second - time.Nanosecond),
			chal: func() admission.Challenge { return f.enrollChal },
		},
		{
			name:  "challenge_expired_exact",
			owner: f.owner, roots: f.roots, aud: testAudience, now: f.enrollChal.ExpiresAt,
			chal: func() admission.Challenge { return f.enrollChal },
		},
		{
			name:  "challenge_expired_after",
			owner: f.owner, roots: f.roots, aud: testAudience, now: f.enrollChal.ExpiresAt.Add(time.Second),
			chal: func() admission.Challenge { return f.enrollChal },
		},
		{
			name:  "challenge_expires_not_after_at",
			owner: f.owner, roots: f.roots, aud: testAudience, now: f.now,
			chal: func() admission.Challenge {
				c := f.makeControlChallenge("revoke", nil)
				c.At = f.now.Add(2 * time.Second)
				c.ExpiresAt = f.now.Add(time.Second)
				return f.signChallenge(c)
			},
		},
		{
			name:  "challenge_ttl_exceeds_max",
			owner: f.owner, roots: f.roots, aud: testAudience, now: f.now,
			chal: func() admission.Challenge {
				c := f.enrollChal
				c.ExpiresAt = c.At.Add(admission.ChallengeTTL + time.Nanosecond)
				return f.signChallenge(c)
			},
		},
		{
			name:  "bad_challenge_signature",
			owner: f.owner, roots: f.roots, aud: testAudience, now: f.now,
			chal: func() admission.Challenge {
				c := f.enrollChal
				c.Signature = slices.Clone(c.Signature)
				c.Signature[0] ^= 0xff
				return c
			},
		},
		{
			name:  "suspend_rejected_when_owner_not_issuer",
			owner: f.owner, roots: f.roots, aud: testAudience, now: f.now,
			chal: func() admission.Challenge {
				c := f.makeControlChallenge("suspend", nil)
				c.Owner = f.ownerPub
				return f.signChallenge(c)
			},
		},
		{
			name:  "revoke_rejected_when_credential_owner_differs",
			owner: f.other, roots: f.roots, aud: testAudience, now: f.now,
			chal: func() admission.Challenge {
				c := f.makeControlChallenge("revoke", nil)
				c.Owner = f.otherPub
				return f.signChallenge(c)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := admission.Approve(tc.owner, tc.chal(), tc.aud, tc.roots, tc.now); !errors.Is(err, admission.ErrDenied) {
				t.Fatalf("Approve(%s) error = %v, want ErrDenied", tc.name, err)
			}
		})
	}
}

func TestApproveBindingAndPurposeRejections(t *testing.T) {
	f := newChallengeFixture(t)
	otherNum := deterministicNumber("comlink1", 12)
	otherCred, err := circuit.Mint(f.issuer, otherNum, f.ownerPub)
	if err != nil {
		t.Fatalf("Mint(otherCred): %v", err)
	}
	otherEndpoint, err := identity.FromComlink(otherCred, f.roots)
	if err != nil {
		t.Fatalf("FromComlink(otherCred): %v", err)
	}
	validPol := admission.CallPolicy{Incoming: true}

	cases := []struct {
		name string
		chal func() admission.Challenge
	}{
		{
			name: "unknown_purpose",
			chal: func() admission.Challenge { return f.makeControlChallenge("unknown", nil) },
		},
		{
			name: "empty_purpose",
			chal: func() admission.Challenge { return f.makeControlChallenge("", nil) },
		},
		{
			name: "enroll_missing_binding",
			chal: func() admission.Challenge { return f.makeControlChallenge("enroll", nil) },
		},
		{
			name: "access_missing_binding",
			chal: func() admission.Challenge { return f.makeControlChallenge("access", nil) },
		},
		{
			name: "refresh_missing_binding",
			chal: func() admission.Challenge { return f.makeControlChallenge("refresh", nil) },
		},
		{
			name: "enroll_with_policy_rejected",
			chal: func() admission.Challenge {
				c := f.enrollChal
				c.Policy = &validPol
				return f.signChallenge(c)
			},
		},
		{
			name: "policy_missing_policy",
			chal: func() admission.Challenge { return f.makeControlChallenge("policy", nil) },
		},
		{
			name: "policy_invalid_policy",
			chal: func() admission.Challenge {
				bad := admission.CallPolicy{Allowed: []string{"invalid"}}
				return f.makeControlChallenge("policy", &bad)
			},
		},
		{
			name: "policy_with_binding_rejected",
			chal: func() admission.Challenge {
				c := f.makeControlChallenge("policy", &validPol)
				draft := f.makeDraft(t, f.now, false)
				c.Binding = &draft
				return f.signChallenge(c)
			},
		},
		{
			name: "revoke_with_policy_rejected",
			chal: func() admission.Challenge { return f.makeControlChallenge("revoke", &validPol) },
		},
		{
			name: "revoke_with_binding_rejected",
			chal: func() admission.Challenge {
				c := f.makeControlChallenge("revoke", nil)
				draft := f.makeDraft(t, f.now, false)
				c.Binding = &draft
				return f.signChallenge(c)
			},
		},
		{
			name: "suspend_with_policy_rejected",
			chal: func() admission.Challenge { return f.makeControlChallenge("suspend", &validPol) },
		},
		{
			name: "suspend_with_binding_rejected",
			chal: func() admission.Challenge {
				c := f.makeControlChallenge("suspend", nil)
				draft := f.makeDraft(t, f.now, false)
				c.Binding = &draft
				return f.signChallenge(c)
			},
		},
		{
			name: "binding_issuer_mismatch",
			chal: func() admission.Challenge {
				c := f.makeBindingChallenge(t, "enroll", f.now, 1, "")
				b := *c.Binding
				b.Issuer = f.otherPub
				c.Binding = &b
				return f.signChallenge(c)
			},
		},
		{
			name: "binding_subject_namespace_mismatch",
			chal: func() admission.Challenge {
				c := f.makeBindingChallenge(t, "enroll", f.now, 1, "")
				b := *c.Binding
				b.Subject.Namespace = "other.namespace/v1"
				c.Binding = &b
				return f.signChallenge(c)
			},
		},
		{
			name: "binding_subject_authority_mismatch",
			chal: func() admission.Challenge {
				c := f.makeBindingChallenge(t, "enroll", f.now, 1, "")
				b := *c.Binding
				b.Subject.Authority = f.otherPub.ID()
				c.Binding = &b
				return f.signChallenge(c)
			},
		},
		{
			name: "binding_subject_id_mismatch",
			chal: func() admission.Challenge {
				c := f.makeBindingChallenge(t, "enroll", f.now, 1, "")
				b := *c.Binding
				b.Subject.ID = deterministicHexID(0x99)
				c.Binding = &b
				return f.signChallenge(c)
			},
		},
		{
			name: "binding_audience_mismatch",
			chal: func() admission.Challenge {
				c := f.makeBindingChallenge(t, "enroll", f.now, 1, "")
				b := *c.Binding
				b.Audience = "https://other.example.invalid/mcp"
				c.Binding = &b
				return f.signChallenge(c)
			},
		},
		{
			name: "binding_status_not_active",
			chal: func() admission.Challenge {
				c := f.makeBindingChallenge(t, "enroll", f.now, 1, "")
				b := *c.Binding
				b.Status = "revoked"
				c.Binding = &b
				return f.signChallenge(c)
			},
		},
		{
			name: "binding_zero_endpoints",
			chal: func() admission.Challenge {
				c := f.makeBindingChallenge(t, "enroll", f.now, 1, "")
				b := *c.Binding
				b.Endpoints = nil
				c.Binding = &b
				return f.signChallenge(c)
			},
		},
		{
			name: "binding_two_endpoints",
			chal: func() admission.Challenge {
				c := f.makeBindingChallenge(t, "enroll", f.now, 1, "")
				b := *c.Binding
				b.Endpoints = []identity.Endpoint{f.endpoint, f.endpoint}
				c.Binding = &b
				return f.signChallenge(c)
			},
		},
		{
			name: "binding_endpoint_mismatch",
			chal: func() admission.Challenge {
				c := f.makeBindingChallenge(t, "enroll", f.now, 1, "")
				b := *c.Binding
				b.Endpoints = []identity.Endpoint{otherEndpoint}
				c.Binding = &b
				return f.signChallenge(c)
			},
		},
		{
			name: "binding_at_after_challenge_at",
			chal: func() admission.Challenge {
				c := f.makeBindingChallenge(t, "enroll", f.now.Add(time.Second), 1, "")
				return c
			},
		},
		{
			name: "binding_ttl_mismatch",
			chal: func() admission.Challenge {
				c := f.makeBindingChallenge(t, "enroll", f.now, 1, "")
				b := *c.Binding
				b.ExpiresAt = b.At.Add(admission.BindingTTL - time.Second)
				c.Binding = &b
				return f.signChallenge(c)
			},
		},
		{
			name: "binding_revision_zero",
			chal: func() admission.Challenge {
				c := f.makeBindingChallenge(t, "enroll", f.now, 1, "")
				b := *c.Binding
				b.Revision = 0
				c.Binding = &b
				return f.signChallenge(c)
			},
		},
		{
			name: "binding_revision_exceeds_1023",
			chal: func() admission.Challenge {
				c := f.makeBindingChallenge(t, "refresh", f.now, 2, "")
				b := *c.Binding
				b.Revision = 1024
				c.Binding = &b
				return f.signChallenge(c)
			},
		},
		{
			name: "binding_revision_1_with_previous",
			chal: func() admission.Challenge {
				c := f.makeBindingChallenge(t, "enroll", f.now, 1, "")
				b := *c.Binding
				b.Previous = deterministicHexID(0x55)
				c.Binding = &b
				return f.signChallenge(c)
			},
		},
		{
			name: "binding_revision_2_empty_previous",
			chal: func() admission.Challenge {
				c := f.makeBindingChallenge(t, "refresh", f.now, 2, "")
				b := *c.Binding
				b.Previous = ""
				c.Binding = &b
				return f.signChallenge(c)
			},
		},
		{
			name: "binding_revision_2_invalid_previous",
			chal: func() admission.Challenge {
				c := f.makeBindingChallenge(t, "refresh", f.now, 2, "")
				b := *c.Binding
				b.Previous = "invalid-previous"
				c.Binding = &b
				return f.signChallenge(c)
			},
		},
		{
			name: "binding_invalid_issuer_signature",
			chal: func() admission.Challenge {
				c := f.makeBindingChallenge(t, "enroll", f.now, 1, "")
				b := *c.Binding
				sigs := map[string][]byte{
					f.issuerPub.ID(): make([]byte, ed25519.SignatureSize),
				}
				b.Signatures = sigs
				c.Binding = &b
				return f.signChallenge(c)
			},
		},
		{
			name: "binding_single_sig_at_mismatch",
			chal: func() admission.Challenge {
				// 1-signature draft with b.At != c.At must be rejected.
				return f.makeBindingChallenge(t, "enroll", f.now.Add(-time.Second), 1, "")
			},
		},
		{
			name: "binding_two_sig_bad_owner_signature",
			chal: func() admission.Challenge {
				draft := f.makeDraft(t, f.now.Add(-time.Hour), false)
				draft.Signatures[f.ownerPub.ID()] = make([]byte, ed25519.SignatureSize)
				c := f.enrollChal
				c.Purpose = "access"
				c.Binding = &draft
				return f.signChallenge(c)
			},
		},
		{
			name: "binding_two_sig_remaining_ttl_at_access_ttl_boundary",
			chal: func() admission.Challenge {
				// Remaining TTL == AccessTTL (<= AccessTTL) must require rotation, not reuse.
				draftAt := f.now.Add(-admission.BindingTTL + admission.AccessTTL)
				draft := f.makeDraft(t, draftAt, true)
				c := f.enrollChal
				c.Purpose = "access"
				c.Binding = &draft
				return f.signChallenge(c)
			},
		},
		{
			name: "binding_three_signatures_rejected",
			chal: func() admission.Challenge {
				draft := f.makeDraft(t, f.now.Add(-time.Hour), true)
				draft.Signatures[f.otherPub.ID()] = make([]byte, ed25519.SignatureSize)
				c := f.enrollChal
				c.Purpose = "access"
				c.Binding = &draft
				return f.signChallenge(c)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			owner := f.owner
			c := tc.chal()
			if c.Purpose == "suspend" {
				owner = f.issuer
			}
			if _, err := admission.Approve(owner, c, testAudience, f.roots, f.now); !errors.Is(err, admission.ErrDenied) {
				t.Fatalf("Approve(%s) error = %v, want ErrDenied", tc.name, err)
			}
		})
	}
}

func TestAdmissionConcurrentSafety(t *testing.T) {
	f := newChallengeFixture(t)
	pol := admission.CallPolicy{
		Incoming: true,
		Allowed:  []string{deterministicNumber("comlink1", 2), deterministicNumber("comlink1", 1)},
		Blocked:  []string{admission.AgentPrime},
	}

	const workers = 8
	const iters = 10
	errs := make(chan error, workers)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				if !admission.ValidNumber(f.cred.Number) || !admission.ValidID(f.subID) {
					errs <- fmt.Errorf("worker %d: unexpected validation failure", worker)
					return
				}
				if !admission.IsReserved(admission.ReservedNumbers()[0]) {
					errs <- fmt.Errorf("worker %d: expected reserved number", worker)
					return
				}
				canon := pol.Canonical()
				if !canon.Valid() || !canon.Accepts(deterministicNumber("comlink1", 1)) || canon.Accepts(admission.AgentPrime) {
					errs <- fmt.Errorf("worker %d: unexpected CallPolicy result", worker)
					return
				}
				id, err := admission.RandomID()
				if err != nil || !admission.ValidID(id) {
					errs <- fmt.Errorf("worker %d: RandomID failed: %v", worker, err)
					return
				}
				if got := admission.TokenHash(id); !admission.ValidID(got) {
					errs <- fmt.Errorf("worker %d: invalid TokenHash %q", worker, got)
					return
				}
				req, err := admission.Request(f.owner, "access", f.subID, testAudience, nil, f.now)
				if err != nil || !req.Valid(testAudience, f.now) {
					errs <- fmt.Errorf("worker %d: Request/Valid failed: %v", worker, err)
					return
				}
				comp, err := admission.Approve(f.owner, f.enrollChal, testAudience, f.roots, f.now)
				if err != nil || comp.ChallengeID != f.enrollChal.ID {
					errs <- fmt.Errorf("worker %d: Approve failed: %v", worker, err)
					return
				}
			}
		}(w)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
}
