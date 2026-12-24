package forum_test

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/WillBeebe/comlink/forum"
)

type testIssuer struct {
	id   string
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

func newTestIssuer(t *testing.T, id string) testIssuer {
	t.Helper()
	pub, priv, err := forum.GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}
	return testIssuer{id: id, pub: pub, priv: priv}
}

func newBaseListing(peerID, issuerID string, rev uint64, now time.Time) forum.ServiceListing {
	return forum.ServiceListing{
		Schema:         forum.ListingSchemaV1,
		PeerID:         peerID,
		IssuerID:       issuerID,
		Revision:       rev,
		IssuedAt:       now.Add(-5 * time.Minute),
		ExpiresAt:      now.Add(1 * time.Hour),
		DisplayName:    "Peer " + peerID,
		Endpoint:       "local://" + peerID,
		Capabilities:   []string{"code.review", "go.test"},
		CostUnits:      40,
		CostUnit:       "credits",
		Availability:   forum.AvailabilityAvailable,
		AvailableSlots: 4,
		Metadata:       map[string]string{"env": "local", "zone": "a"},
	}
}

func mustSign(t *testing.T, l forum.ServiceListing, priv ed25519.PrivateKey) forum.SignedListing {
	t.Helper()
	sl, err := forum.SignListing(l, priv)
	if err != nil {
		t.Fatalf("SignListing(%s rev %d): %v", l.PeerID, l.Revision, err)
	}
	return sl
}

func mustTrustStore(t *testing.T, issuers ...forum.TrustedIssuer) *forum.TrustStore {
	t.Helper()
	ts, err := forum.NewTrustStore(forum.TrustConfig{
		Schema:  forum.TrustSchemaV1,
		Issuers: issuers,
	})
	if err != nil {
		t.Fatalf("NewTrustStore: %v", err)
	}
	return ts
}

func TestTamperingEveryFieldRejected(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	iss := newTestIssuer(t, "issuer-main")
	ts := mustTrustStore(t, forum.TrustedIssuer{
		IssuerID:  iss.id,
		PublicKey: forum.EncodePublicKey(iss.pub),
	})

	base := newBaseListing("peer-alpha", iss.id, 1, now)
	valid := mustSign(t, base, iss.priv)

	cases := []struct {
		name    string
		mutate  func(*forum.SignedListing)
		wantErr error
	}{
		{
			name:    "schema tampered",
			mutate:  func(s *forum.SignedListing) { s.Listing.Schema = "forum.listing/v2" },
			wantErr: forum.ErrInvalidSchema,
		},
		{
			name:    "peer_id tampered",
			mutate:  func(s *forum.SignedListing) { s.Listing.PeerID = "peer-evil" },
			wantErr: forum.ErrInvalidSignature,
		},
		{
			name:    "issuer_id tampered",
			mutate:  func(s *forum.SignedListing) { s.Listing.IssuerID = "issuer-other" },
			wantErr: forum.ErrUnknownIssuer,
		},
		{
			name:    "revision tampered",
			mutate:  func(s *forum.SignedListing) { s.Listing.Revision = 2 },
			wantErr: forum.ErrInvalidSignature,
		},
		{
			name:    "issued_at tampered",
			mutate:  func(s *forum.SignedListing) { s.Listing.IssuedAt = s.Listing.IssuedAt.Add(time.Second) },
			wantErr: forum.ErrInvalidSignature,
		},
		{
			name:    "expires_at tampered",
			mutate:  func(s *forum.SignedListing) { s.Listing.ExpiresAt = s.Listing.ExpiresAt.Add(time.Hour) },
			wantErr: forum.ErrInvalidSignature,
		},
		{
			name:    "display_name tampered",
			mutate:  func(s *forum.SignedListing) { s.Listing.DisplayName = "Spoofed Name" },
			wantErr: forum.ErrInvalidSignature,
		},
		{
			name:    "endpoint tampered",
			mutate:  func(s *forum.SignedListing) { s.Listing.Endpoint = "local://hijack" },
			wantErr: forum.ErrInvalidSignature,
		},
		{
			name:    "capability added",
			mutate:  func(s *forum.SignedListing) { s.Listing.Capabilities = append(s.Listing.Capabilities, "admin.exec") },
			wantErr: forum.ErrInvalidSignature,
		},
		{
			name:    "capability reordered",
			mutate:  func(s *forum.SignedListing) { s.Listing.Capabilities = []string{"go.test", "code.review"} },
			wantErr: forum.ErrInvalidSignature,
		},
		{
			name:    "cost_units tampered",
			mutate:  func(s *forum.SignedListing) { s.Listing.CostUnits = 1 },
			wantErr: forum.ErrInvalidSignature,
		},
		{
			name:    "cost_unit tampered",
			mutate:  func(s *forum.SignedListing) { s.Listing.CostUnit = "tokens" },
			wantErr: forum.ErrInvalidSignature,
		},
		{
			name:    "availability tampered",
			mutate:  func(s *forum.SignedListing) { s.Listing.Availability = forum.AvailabilityDegraded },
			wantErr: forum.ErrInvalidSignature,
		},
		{
			name:    "available_slots tampered",
			mutate:  func(s *forum.SignedListing) { s.Listing.AvailableSlots = 99 },
			wantErr: forum.ErrInvalidSignature,
		},
		{
			name:    "metadata value tampered",
			mutate:  func(s *forum.SignedListing) { s.Listing.Metadata["zone"] = "z" },
			wantErr: forum.ErrInvalidSignature,
		},
		{
			name:    "metadata extra key tampered",
			mutate:  func(s *forum.SignedListing) { s.Listing.Metadata["injected"] = "true" },
			wantErr: forum.ErrInvalidSignature,
		},
		{
			name:    "signature empty",
			mutate:  func(s *forum.SignedListing) { s.Signature = "" },
			wantErr: forum.ErrInvalidSignature,
		},
		{
			name:    "signature invalid base64",
			mutate:  func(s *forum.SignedListing) { s.Signature = "!!!not-base64!!!" },
			wantErr: forum.ErrInvalidSignature,
		},
		{
			name:    "signature truncated",
			mutate:  func(s *forum.SignedListing) { s.Signature = base64.StdEncoding.EncodeToString([]byte("short")) },
			wantErr: forum.ErrInvalidSignature,
		},
		{
			name: "signature bit flipped",
			mutate: func(s *forum.SignedListing) {
				raw, _ := base64.StdEncoding.DecodeString(s.Signature)
				raw[0] ^= 0xff
				s.Signature = base64.StdEncoding.EncodeToString(raw)
			},
			wantErr: forum.ErrInvalidSignature,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir, err := forum.NewDirectory(ts)
			if err != nil {
				t.Fatalf("NewDirectory: %v", err)
			}
			tampered := forum.SignedListing{
				Listing:   valid.Listing.Clone(),
				Signature: valid.Signature,
			}
			tc.mutate(&tampered)
			err = dir.Upsert(tampered, now)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Upsert(%s): got err %v, want %v", tc.name, err, tc.wantErr)
			}
			if got := len(dir.ActiveListings(now)); got != 0 {
				t.Fatalf("directory should remain empty after rejected tampered listing, got %d", got)
			}
		})
	}
}

func TestMonotonicRevisionsRollbackReplayEquivocation(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	iss := newTestIssuer(t, "issuer-main")
	ts := mustTrustStore(t, forum.TrustedIssuer{
		IssuerID:  iss.id,
		PublicKey: forum.EncodePublicKey(iss.pub),
	})
	dir, err := forum.NewDirectory(ts)
	if err != nil {
		t.Fatalf("NewDirectory: %v", err)
	}

	rev1 := mustSign(t, newBaseListing("peer-a", iss.id, 1, now), iss.priv)
	l2 := newBaseListing("peer-a", iss.id, 2, now)
	l2.CostUnits = 30
	rev2 := mustSign(t, l2, iss.priv)

	l2Conflict := newBaseListing("peer-a", iss.id, 2, now)
	l2Conflict.CostUnits = 99
	rev2Conflict := mustSign(t, l2Conflict, iss.priv)

	l5 := newBaseListing("peer-a", iss.id, 5, now)
	l5.CostUnits = 20
	rev5 := mustSign(t, l5, iss.priv)

	if err := dir.Upsert(rev1, now); err != nil {
		t.Fatalf("Upsert rev1: %v", err)
	}
	if err := dir.Upsert(rev2, now); err != nil {
		t.Fatalf("Upsert rev2: %v", err)
	}
	if err := dir.Upsert(rev1, now); !errors.Is(err, forum.ErrRollback) {
		t.Fatalf("rollback rev1: got %v, want ErrRollback", err)
	}
	if err := dir.Upsert(rev2, now); !errors.Is(err, forum.ErrReplayRevision) {
		t.Fatalf("replay rev2: got %v, want ErrReplayRevision", err)
	}
	if err := dir.Upsert(rev2Conflict, now); !errors.Is(err, forum.ErrEquivocation) {
		t.Fatalf("equivocation rev2: got %v, want ErrEquivocation", err)
	}
	if err := dir.Upsert(rev5, now); err != nil {
		t.Fatalf("Upsert rev5: %v", err)
	}
	if err := dir.Upsert(rev2, now); !errors.Is(err, forum.ErrRollback) {
		t.Fatalf("rollback rev2 after rev5: got %v, want ErrRollback", err)
	}

	active := dir.ActiveListings(now)
	if len(active) != 1 || active[0].Listing.Revision != 5 || active[0].Listing.CostUnits != 20 {
		t.Fatalf("unexpected active listing: %+v", active)
	}
}

func TestTamperedHighRevisionDoesNotPoisonWatermark(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	iss := newTestIssuer(t, "issuer-main")
	ts := mustTrustStore(t, forum.TrustedIssuer{
		IssuerID:  iss.id,
		PublicKey: forum.EncodePublicKey(iss.pub),
	})
	dir, err := forum.NewDirectory(ts)
	if err != nil {
		t.Fatalf("NewDirectory: %v", err)
	}

	rev1 := mustSign(t, newBaseListing("peer-a", iss.id, 1, now), iss.priv)
	if err := dir.Upsert(rev1, now); err != nil {
		t.Fatalf("Upsert rev1: %v", err)
	}

	// Attacker tries to poison high-water mark with tampered rev 999999.
	forged := rev1
	forged.Listing = rev1.Listing.Clone()
	forged.Listing.Revision = 999999
	if err := dir.Upsert(forged, now); !errors.Is(err, forum.ErrInvalidSignature) {
		t.Fatalf("forged rev 999999: got %v, want ErrInvalidSignature", err)
	}

	// Legitimate rev 2 must still be accepted cleanly.
	rev2 := mustSign(t, newBaseListing("peer-a", iss.id, 2, now), iss.priv)
	if err := dir.Upsert(rev2, now); err != nil {
		t.Fatalf("legitimate rev2 rejected after forged attempt: %v", err)
	}
}

func TestRollbackBlockedAfterExpiryAndViaWatermarks(t *testing.T) {
	t0 := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	iss := newTestIssuer(t, "issuer-main")
	ts := mustTrustStore(t, forum.TrustedIssuer{
		IssuerID:  iss.id,
		PublicKey: forum.EncodePublicKey(iss.pub),
	})
	dir, err := forum.NewDirectory(ts)
	if err != nil {
		t.Fatalf("NewDirectory: %v", err)
	}

	// Accept rev 3 that expires at t0 + 30m.
	l3 := newBaseListing("peer-a", iss.id, 3, t0)
	l3.ExpiresAt = t0.Add(30 * time.Minute)
	if err := dir.Upsert(mustSign(t, l3, iss.priv), t0); err != nil {
		t.Fatalf("Upsert rev3: %v", err)
	}

	// At t0 + 1h, rev 3 is expired, but replaying rev 2 (even with a longer expiry!) must fail with ErrRollback.
	t1 := t0.Add(1 * time.Hour)
	l2Long := newBaseListing("peer-a", iss.id, 2, t0)
	l2Long.ExpiresAt = t1.Add(2 * time.Hour)
	if err := dir.Upsert(mustSign(t, l2Long, iss.priv), t1); !errors.Is(err, forum.ErrRollback) {
		t.Fatalf("rollback after expiry: got %v, want ErrRollback", err)
	}

	// Cross-run watermarks option enforces monotonic floor on a fresh Directory.
	dir2, err := forum.NewDirectory(ts, forum.WithWatermarks(dir.HighWaterMarks()))
	if err != nil {
		t.Fatalf("NewDirectory with watermarks: %v", err)
	}
	if err := dir2.Upsert(mustSign(t, l2Long, iss.priv), t1); !errors.Is(err, forum.ErrRollback) {
		t.Fatalf("watermark rollback rev2: got %v, want ErrRollback", err)
	}
	l3Replay := newBaseListing("peer-a", iss.id, 3, t1)
	if err := dir2.Upsert(mustSign(t, l3Replay, iss.priv), t1); !errors.Is(err, forum.ErrReplayRevision) {
		t.Fatalf("watermark replay rev3: got %v, want ErrReplayRevision", err)
	}
	l4 := newBaseListing("peer-a", iss.id, 4, t1)
	if err := dir2.Upsert(mustSign(t, l4, iss.priv), t1); err != nil {
		t.Fatalf("watermark valid rev4: %v", err)
	}
}

func TestUnknownIssuerPeerScopingAndKeyRotation(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	issGeneral := newTestIssuer(t, "issuer-general")
	issScoped := newTestIssuer(t, "issuer-scoped")
	issUnknown := newTestIssuer(t, "issuer-unknown")

	ts := mustTrustStore(t,
		forum.TrustedIssuer{
			IssuerID:  issGeneral.id,
			PublicKey: forum.EncodePublicKey(issGeneral.pub),
		},
		forum.TrustedIssuer{
			IssuerID:     issScoped.id,
			PublicKey:    forum.EncodePublicKey(issScoped.pub),
			AllowedPeers: []string{"peer-scoped-only"},
		},
	)
	dir, err := forum.NewDirectory(ts)
	if err != nil {
		t.Fatalf("NewDirectory: %v", err)
	}

	// Unknown issuer rejected.
	rogue := mustSign(t, newBaseListing("peer-a", issUnknown.id, 1, now), issUnknown.priv)
	if err := dir.Upsert(rogue, now); !errors.Is(err, forum.ErrUnknownIssuer) {
		t.Fatalf("unknown issuer: got %v, want ErrUnknownIssuer", err)
	}

	// Known issuer ID signed with wrong private key rejected.
	wrongKey := mustSign(t, newBaseListing("peer-a", issGeneral.id, 1, now), issUnknown.priv)
	if err := dir.Upsert(wrongKey, now); !errors.Is(err, forum.ErrInvalidSignature) {
		t.Fatalf("wrong private key for known issuer: got %v, want ErrInvalidSignature", err)
	}

	// Scoped issuer signing for an unlisted peer rejected.
	outOfScope := mustSign(t, newBaseListing("peer-other", issScoped.id, 1, now), issScoped.priv)
	if err := dir.Upsert(outOfScope, now); !errors.Is(err, forum.ErrUnauthorizedIssuerForPeer) {
		t.Fatalf("out-of-scope peer: got %v, want ErrUnauthorizedIssuerForPeer", err)
	}

	// Scoped issuer signing for allowed peer accepted.
	inScope := mustSign(t, newBaseListing("peer-scoped-only", issScoped.id, 1, now), issScoped.priv)
	if err := dir.Upsert(inScope, now); err != nil {
		t.Fatalf("in-scope peer: %v", err)
	}

	// Key rotation: rev 2 for peer-scoped-only signed by pinned issuer-general succeeds.
	rotated := mustSign(t, newBaseListing("peer-scoped-only", issGeneral.id, 2, now), issGeneral.priv)
	if err := dir.Upsert(rotated, now); err != nil {
		t.Fatalf("key rotation upgrade: %v", err)
	}
}

func TestExpiryAndTimeBoundaries(t *testing.T) {
	t0 := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	iss := newTestIssuer(t, "issuer-main")
	ts := mustTrustStore(t, forum.TrustedIssuer{
		IssuerID:  iss.id,
		PublicKey: forum.EncodePublicKey(iss.pub),
	})

	dirAtExpiry, err := forum.NewDirectory(ts)
	if err != nil {
		t.Fatalf("NewDirectory: %v", err)
	}

	// Already expired at ingestion.
	expired := newBaseListing("peer-exp", iss.id, 1, t0)
	expired.IssuedAt = t0.Add(-2 * time.Hour)
	expired.ExpiresAt = t0 // Exact boundary: now == ExpiresAt is expired.
	if err := dirAtExpiry.Upsert(mustSign(t, expired, iss.priv), t0); !errors.Is(err, forum.ErrExpired) {
		t.Fatalf("exact expiry boundary: got %v, want ErrExpired", err)
	}

	// Fresh directory evaluated 1ns before expiry accepts the listing.
	dir, err := forum.NewDirectory(ts)
	if err != nil {
		t.Fatalf("NewDirectory: %v", err)
	}
	justBefore := t0.Add(-time.Nanosecond)
	if err := dir.Upsert(mustSign(t, expired, iss.priv), justBefore); err != nil {
		t.Fatalf("1ns before expiry should be valid, got %v", err)
	}

	// Search at justBefore returns the peer; search at t0 skips it as expired.
	resBefore, err := dir.Search(forum.Query{Capabilities: []string{"code.review"}}, justBefore)
	if err != nil {
		t.Fatalf("Search before expiry: %v", err)
	}
	if len(resBefore.Candidates) != 1 || resBefore.ExpiredSkipped != 0 {
		t.Fatalf("expected 1 candidate before expiry, got %d (expired_skipped=%d)", len(resBefore.Candidates), resBefore.ExpiredSkipped)
	}

	resAtExpiry, err := dir.Search(forum.Query{Capabilities: []string{"code.review"}}, t0)
	if err != nil {
		t.Fatalf("Search at expiry: %v", err)
	}
	if len(resAtExpiry.Candidates) != 0 || resAtExpiry.ExpiredSkipped != 1 {
		t.Fatalf("expected 0 candidates and 1 expired_skipped at expiry, got %d (expired_skipped=%d)", len(resAtExpiry.Candidates), resAtExpiry.ExpiredSkipped)
	}

	// Not-yet-valid listing rejected with default 0 clock skew.
	future := newBaseListing("peer-future", iss.id, 1, t0)
	future.IssuedAt = t0.Add(15 * time.Second)
	future.ExpiresAt = t0.Add(1 * time.Hour)
	signedFuture := mustSign(t, future, iss.priv)
	if err := dir.Upsert(signedFuture, t0); !errors.Is(err, forum.ErrNotYetValid) {
		t.Fatalf("future issued_at: got %v, want ErrNotYetValid", err)
	}

	// Accepted when within configured clock skew.
	dirSkew, err := forum.NewDirectory(ts, forum.WithMaxClockSkew(30*time.Second))
	if err != nil {
		t.Fatalf("NewDirectory skew: %v", err)
	}
	if err := dirSkew.Upsert(signedFuture, t0); err != nil {
		t.Fatalf("future issued_at within skew should succeed: %v", err)
	}
}

func TestExactCapabilityMatchingBudgetAndAvailabilityFilters(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	iss := newTestIssuer(t, "issuer-main")
	ts := mustTrustStore(t, forum.TrustedIssuer{
		IssuerID:  iss.id,
		PublicKey: forum.EncodePublicKey(iss.pub),
	})
	dir, err := forum.NewDirectory(ts)
	if err != nil {
		t.Fatalf("NewDirectory: %v", err)
	}

	pExact := newBaseListing("peer-exact", iss.id, 1, now)
	pExact.Capabilities = []string{"code.review", "go.test"}
	pExact.CostUnits = 40
	pExact.CostUnit = "credits"

	pCase := newBaseListing("peer-case", iss.id, 1, now)
	pCase.Capabilities = []string{"CODE.REVIEW", "code.review.extra"}
	pCase.CostUnits = 10

	pOtherUnit := newBaseListing("peer-usd", iss.id, 1, now)
	pOtherUnit.Capabilities = []string{"code.review"}
	pOtherUnit.CostUnits = 5
	pOtherUnit.CostUnit = "usd_cents"

	pOffline := newBaseListing("peer-offline", iss.id, 1, now)
	pOffline.Capabilities = []string{"code.review"}
	pOffline.CostUnits = 1
	pOffline.Availability = forum.AvailabilityOffline
	pOffline.AvailableSlots = 0

	for _, l := range []forum.ServiceListing{pExact, pCase, pOtherUnit, pOffline} {
		if err := dir.Upsert(mustSign(t, l, iss.priv), now); err != nil {
			t.Fatalf("Upsert %s: %v", l.PeerID, err)
		}
	}

	// Exact capability + cost_unit + max_budget filter.
	maxBudget := uint64(40)
	res, err := dir.Search(forum.Query{
		Capabilities: []string{"code.review"},
		MaxBudget:    &maxBudget,
		CostUnit:     "credits",
	}, now)
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	if len(res.Candidates) != 1 || res.Candidates[0].PeerID != "peer-exact" {
		t.Fatalf("expected only peer-exact, got %+v", res.Candidates)
	}
	if res.Candidates[0].BudgetHeadroom == nil || *res.Candidates[0].BudgetHeadroom != 0 {
		t.Fatalf("expected budget headroom 0, got %+v", res.Candidates[0].BudgetHeadroom)
	}

	// Wildcard/prefix must NOT match.
	resWild, err := dir.Search(forum.Query{Capabilities: []string{"code.*"}}, now)
	if err != nil {
		t.Fatalf("Search wildcard: %v", err)
	}
	if len(resWild.Candidates) != 0 {
		t.Fatalf("wildcard must not match any peers, got %d", len(resWild.Candidates))
	}

	// Including offline explicitly exposes peer-offline (ranked last).
	resWithOffline, err := dir.Search(forum.Query{
		Capabilities:    []string{"code.review"},
		CostUnit:        "credits",
		MinAvailability: forum.AvailabilityOffline,
	}, now)
	if err != nil {
		t.Fatalf("Search with offline: %v", err)
	}
	if len(resWithOffline.Candidates) != 2 || resWithOffline.Candidates[1].PeerID != "peer-offline" {
		t.Fatalf("expected peer-offline ranked last, got %+v", resWithOffline.Candidates)
	}
}

func TestDeterministicRankingTiesAndOrderInvariance(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	iss := newTestIssuer(t, "issuer-main")
	ts := mustTrustStore(t, forum.TrustedIssuer{
		IssuerID:  iss.id,
		PublicKey: forum.EncodePublicKey(iss.pub),
	})

	makePeer := func(id string, rev uint64, avail forum.Availability, cost uint64, slots uint32, caps []string) forum.SignedListing {
		l := newBaseListing(id, iss.id, rev, now)
		l.Availability = avail
		l.CostUnits = cost
		l.AvailableSlots = slots
		l.Capabilities = caps
		return mustSign(t, l, iss.priv)
	}

	// Construct peers exercising every tie-breaking tier:
	// 1. peer-1-cheap: available, cost 20, slots 2, 2 caps
	// 2. peer-2-slots: available, cost 30, slots 8, 2 caps (beats slots=4)
	// 3. peer-3-spec-a: available, cost 30, slots 4, 1 cap, rev 1 (specialist beats 2 caps; peer_id beats peer-4-spec-b despite lower rev!)
	// 4. peer-4-spec-b: available, cost 30, slots 4, 1 cap, rev 99 (revision MUST NOT break ties!)
	// 5. peer-5-gen: available, cost 30, slots 4, 2 caps
	// 6. peer-6-degraded: degraded, cost 5, slots 10, 1 cap (cheaper, but degraded < available)
	// 7. peer-7-busy: busy, cost 1, slots 10, 1 cap (cheapest, but busy < degraded)
	peers := []forum.SignedListing{
		makePeer("peer-7-busy", 1, forum.AvailabilityBusy, 1, 10, []string{"code.review"}),
		makePeer("peer-4-spec-b", 99, forum.AvailabilityAvailable, 30, 4, []string{"code.review"}),
		makePeer("peer-5-gen", 1, forum.AvailabilityAvailable, 30, 4, []string{"code.review", "go.test"}),
		makePeer("peer-2-slots", 1, forum.AvailabilityAvailable, 30, 8, []string{"code.review", "go.test"}),
		makePeer("peer-6-degraded", 1, forum.AvailabilityDegraded, 5, 10, []string{"code.review"}),
		makePeer("peer-3-spec-a", 1, forum.AvailabilityAvailable, 30, 4, []string{"code.review"}),
		makePeer("peer-1-cheap", 1, forum.AvailabilityAvailable, 20, 2, []string{"code.review", "go.test"}),
	}

	wantOrder := []string{
		"peer-1-cheap",
		"peer-2-slots",
		"peer-3-spec-a",
		"peer-4-spec-b",
		"peer-5-gen",
		"peer-6-degraded",
		"peer-7-busy",
	}

	// Run multiple input permutations to prove strict order invariance.
	permutations := [][]forum.SignedListing{
		peers,
		slices.Clone(peers),
		{peers[6], peers[5], peers[4], peers[3], peers[2], peers[1], peers[0]},
		{peers[3], peers[0], peers[5], peers[1], peers[6], peers[2], peers[4]},
	}
	slices.Reverse(permutations[1])

	for i, perm := range permutations {
		dir, err := forum.NewDirectory(ts)
		if err != nil {
			t.Fatalf("NewDirectory: %v", err)
		}
		rep := dir.IngestBatch(perm, now)
		if rep.RejectedCount != 0 {
			t.Fatalf("perm %d unexpected rejections: %+v", i, rep.Rejections)
		}
		res, err := dir.Search(forum.Query{
			Capabilities:    []string{"code.review"},
			CostUnit:        "credits",
			MinAvailability: forum.AvailabilityBusy,
		}, now)
		if err != nil {
			t.Fatalf("perm %d Search: %v", i, err)
		}

		gotOrder := make([]string, len(res.Candidates))
		for idx, c := range res.Candidates {
			if c.Rank != idx+1 {
				t.Fatalf("perm %d candidate %s rank=%d want %d", i, c.PeerID, c.Rank, idx+1)
			}
			gotOrder[idx] = c.PeerID
		}
		if !slices.Equal(gotOrder, wantOrder) {
			t.Fatalf("perm %d ranking mismatch:\ngot:  %v\nwant: %v", i, gotOrder, wantOrder)
		}
	}
}

func TestNeverAuthorizesThroughDiscoveryAndStrictJSON(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	sample, err := forum.BuildSampleDataset(now, true)
	if err != nil {
		t.Fatalf("BuildSampleDataset: %v", err)
	}
	ts, err := forum.NewTrustStore(sample.Trust)
	if err != nil {
		t.Fatalf("NewTrustStore: %v", err)
	}
	dir, err := forum.NewDirectory(ts)
	if err != nil {
		t.Fatalf("NewDirectory: %v", err)
	}
	dir.IngestBatch(sample.Directory.Listings, now)

	res, err := dir.Search(forum.Query{Capabilities: []string{"code.review"}}, now)
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	if !res.AdvisoryOnly || res.AuthorizationGranted {
		t.Fatalf("trust boundary violation: advisory_only=%v authorization_granted=%v", res.AdvisoryOnly, res.AuthorizationGranted)
	}
	if res.Notice == "" {
		t.Fatal("expected non-empty advisory notice")
	}
	for _, c := range res.Candidates {
		if !c.AdvisoryOnly {
			t.Fatalf("candidate %s must have AdvisoryOnly=true", c.PeerID)
		}
	}

	// Mutating returned candidate slices/maps must not affect subsequent searches.
	res.Candidates[0].Capabilities[0] = "MUTATED"
	if res.Candidates[0].Metadata != nil {
		res.Candidates[0].Metadata["injected"] = "yes"
	}
	res2, err := dir.Search(forum.Query{Capabilities: []string{"code.review"}}, now)
	if err != nil {
		t.Fatalf("Search 2: %v", err)
	}
	if res2.Candidates[0].Capabilities[0] == "MUTATED" {
		t.Fatal("directory internal slice aliased to caller")
	}
	if _, leaked := res2.Candidates[0].Metadata["injected"]; leaked {
		t.Fatal("directory internal metadata map aliased to caller")
	}

	// Unknown authorization/public_key smuggling fields in directory JSON must be rejected.
	smuggled := []byte(`{
		"schema": "forum.directory/v1",
		"listings": [{
			"listing": {
				"schema": "forum.listing/v1",
				"peer_id": "peer-a",
				"issuer_id": "issuer-ops-alpha",
				"revision": 1,
				"issued_at": "2026-12-13T11:00:00Z",
				"expires_at": "2026-12-13T13:00:00Z",
				"capabilities": ["code.review"],
				"cost_units": 10,
				"cost_unit": "credits",
				"availability": "available",
				"available_slots": 1,
				"authorized": true
			},
			"signature": "AAAA"
		}]
	}`)
	if _, err := forum.ParseDirectoryDocument(smuggled); err == nil {
		t.Fatal("expected ParseDirectoryDocument to reject unknown field 'authorized'")
	}

	// Invalid TrustConfig checks.
	if _, err := forum.NewTrustStore(forum.TrustConfig{Schema: forum.TrustSchemaV1}); !errors.Is(err, forum.ErrInvalidTrustConfig) {
		t.Fatalf("empty trust config: got %v, want ErrInvalidTrustConfig", err)
	}
	if _, err := forum.ParseTrustConfig([]byte(`{"schema":"forum.trust/v1","issuers":[],"extra":1}`)); !errors.Is(err, forum.ErrInvalidTrustConfig) {
		t.Fatalf("unknown field in trust config: got %v, want ErrInvalidTrustConfig", err)
	}
}

func TestExpiredNewerRevisionSupersedesOlderAndChecksFloorFirst(t *testing.T) {
	iss := newTestIssuer(t, "issuer-main")
	ts := mustTrustStore(t, forum.TrustedIssuer{
		IssuerID:  iss.id,
		PublicKey: forum.EncodePublicKey(iss.pub),
	})

	t10 := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	t11 := time.Date(2026, 12, 13, 11, 0, 0, 0, time.UTC)
	t12 := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	t13 := time.Date(2026, 12, 13, 13, 0, 0, 0, time.UTC)
	t18 := time.Date(2026, 12, 13, 18, 0, 0, 0, time.UTC)

	// Revision 1: available until 18:00.
	l1 := newBaseListing("peer-p", iss.id, 1, t10)
	l1.IssuedAt = t10
	l1.ExpiresAt = t18
	l1.Availability = forum.AvailabilityAvailable
	l1.AvailableSlots = 2
	rev1 := mustSign(t, l1, iss.priv)

	// Revision 2: offline until 12:00 (supersedes rev 1).
	l2 := newBaseListing("peer-p", iss.id, 2, t10)
	l2.IssuedAt = t10.Add(10 * time.Minute)
	l2.ExpiresAt = t12
	l2.Availability = forum.AvailabilityOffline
	l2.AvailableSlots = 0
	rev2 := mustSign(t, l2, iss.priv)

	// At 11:00: rev 2 is active and offline -> default Search returns 0 candidates.
	dir11, err := forum.NewDirectory(ts)
	if err != nil {
		t.Fatalf("NewDirectory: %v", err)
	}
	rep11 := dir11.IngestBatch([]forum.SignedListing{rev1, rev2}, t11)
	if rep11.RejectedCount != 0 || rep11.ActivePeers != 1 {
		t.Fatalf("at 11:00 expected 0 rejections and 1 active peer, got %+v", rep11)
	}
	res11, err := dir11.Search(forum.Query{Capabilities: []string{"code.review"}}, t11)
	if err != nil {
		t.Fatalf("Search 11:00: %v", err)
	}
	if len(res11.Candidates) != 0 {
		t.Fatalf("at 11:00 expected 0 candidates (rev 2 offline), got %+v", res11.Candidates)
	}

	// At 13:00: rev 2 is authenticated and expired; it MUST supersede rev 1 rather than
	// leaving rev 1 active and rankable.
	dir13, err := forum.NewDirectory(ts)
	if err != nil {
		t.Fatalf("NewDirectory: %v", err)
	}
	rep13 := dir13.IngestBatch([]forum.SignedListing{rev1, rev2}, t13)
	if rep13.RejectedCount != 1 || !errors.Is(rep13.Rejections[0].Err, forum.ErrExpired) {
		t.Fatalf("at 13:00 expected 1 ErrExpired rejection, got %+v", rep13.Rejections)
	}
	if rep13.ActivePeers != 0 || len(rep13.AcceptedPeers) != 0 {
		t.Fatalf("at 13:00 rev 1 must be suppressed by expired rev 2: active=%d accepted_peers=%v", rep13.ActivePeers, rep13.AcceptedPeers)
	}
	if got := rep13.HighWaterMarks["peer-p"]; got != 2 {
		t.Fatalf("high-water mark for peer-p=%d, want 2", got)
	}
	res13, err := dir13.Search(forum.Query{Capabilities: []string{"code.review"}}, t13)
	if err != nil {
		t.Fatalf("Search 13:00: %v", err)
	}
	if len(res13.Candidates) != 0 {
		t.Fatalf("at 13:00 rev 1 must not be ranked after rev 2 expired, got %+v", res13.Candidates)
	}

	// Reversed order at 13:00 ([rev2, rev1]): rev 2 expires and sets high-water=2,
	// so rev 1 is rejected as ErrRollback (not admitted).
	dirRev, err := forum.NewDirectory(ts)
	if err != nil {
		t.Fatalf("NewDirectory: %v", err)
	}
	repRev := dirRev.IngestBatch([]forum.SignedListing{rev2, rev1}, t13)
	if repRev.RejectedCount != 2 {
		t.Fatalf("reversed batch expected 2 rejections, got %+v", repRev)
	}
	if !errors.Is(repRev.Rejections[0].Err, forum.ErrExpired) || !errors.Is(repRev.Rejections[1].Err, forum.ErrRollback) {
		t.Fatalf("reversed batch rejections want [ErrExpired, ErrRollback], got %+v", repRev.Rejections)
	}
	if repRev.ActivePeers != 0 {
		t.Fatalf("reversed batch should have 0 active peers, got %d", repRev.ActivePeers)
	}

	// Watermark floor check runs BEFORE expiry: watermark 3 with expired rev 2 must return ErrRollback.
	dirWM, err := forum.NewDirectory(ts, forum.WithWatermarks(map[string]uint64{"peer-p": 3}))
	if err != nil {
		t.Fatalf("NewDirectory with watermark: %v", err)
	}
	if err := dirWM.Upsert(rev2, t13); !errors.Is(err, forum.ErrRollback) {
		t.Fatalf("expired rev 2 under watermark 3: got %v, want ErrRollback", err)
	}
}

func TestEmptyAllowedPeersDenyAllAndJSONRoundTrip(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	issDeny := newTestIssuer(t, "issuer-deny-all")
	issOpen := newTestIssuer(t, "issuer-unrestricted")

	cfg := forum.TrustConfig{
		Schema: forum.TrustSchemaV1,
		Issuers: []forum.TrustedIssuer{
			{
				IssuerID:     issDeny.id,
				PublicKey:    forum.EncodePublicKey(issDeny.pub),
				AllowedPeers: []string{}, // Explicit empty list => deny-all
			},
			{
				IssuerID:     issOpen.id,
				PublicKey:    forum.EncodePublicKey(issOpen.pub),
				AllowedPeers: nil, // Omitted => unrestricted
			},
		},
	}

	// JSON round-trip must preserve "allowed_peers":[] vs omitted "allowed_peers".
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("json.Marshal TrustConfig: %v", err)
	}
	if !strings.Contains(string(raw), `"allowed_peers":[]`) {
		t.Fatalf("marshaled TrustConfig lost explicit empty allowed_peers: %s", string(raw))
	}

	parsed, err := forum.ParseTrustConfig(raw)
	if err != nil {
		t.Fatalf("ParseTrustConfig round-trip: %v", err)
	}
	if parsed.Issuers[0].AllowedPeers == nil || len(parsed.Issuers[0].AllowedPeers) != 0 {
		t.Fatalf("expected non-nil empty AllowedPeers after round-trip, got %#v", parsed.Issuers[0].AllowedPeers)
	}
	if parsed.Issuers[1].AllowedPeers != nil {
		t.Fatalf("expected nil AllowedPeers for omitted issuer after round-trip, got %#v", parsed.Issuers[1].AllowedPeers)
	}

	ts, err := forum.NewTrustStore(parsed)
	if err != nil {
		t.Fatalf("NewTrustStore: %v", err)
	}
	dir, err := forum.NewDirectory(ts)
	if err != nil {
		t.Fatalf("NewDirectory: %v", err)
	}

	// Issuer with explicit allowed_peers: [] must fail for any peer.
	deniedListing := mustSign(t, newBaseListing("peer-p", issDeny.id, 1, now), issDeny.priv)
	if err := dir.Upsert(deniedListing, now); !errors.Is(err, forum.ErrUnauthorizedIssuerForPeer) {
		t.Fatalf("empty allowed_peers must deny all peers: got %v, want ErrUnauthorizedIssuerForPeer", err)
	}

	// Issuer with omitted allowed_peers remains unrestricted.
	openListing := mustSign(t, newBaseListing("peer-p", issOpen.id, 1, now), issOpen.priv)
	if err := dir.Upsert(openListing, now); err != nil {
		t.Fatalf("omitted allowed_peers should allow peer-p: %v", err)
	}
}
