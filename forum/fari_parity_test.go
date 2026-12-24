package forum_test

import (
	"testing"
	"time"

	"github.com/WillBeebe/comlink/forum"
	"github.com/WillBeebe/comlink/forum/internal/faridirectory"
	"github.com/WillBeebe/comlink/forum/internal/farisample"
	"github.com/WillBeebe/comlink/forum/internal/faritrust"
	"github.com/WillBeebe/comlink/forum/internal/faritypes"
)

func TestFariTypesAndReportParity(t *testing.T) {
	rep := forum.NewReport(forum.StatusOK, "verified directory", map[string]any{"count": 1})
	if rep.Schema != forum.ReportSchemaV1 || rep.Project != "forum" {
		t.Fatalf("unexpected report envelope: %+v", rep)
	}
	vOut, err := faritypes.TryValidateReportEnvelope(rep.Schema, rep.Project, rep.Status, rep.Summary, true)
	if err != nil || !vOut.Ok {
		t.Fatalf("ValidateReportEnvelope(%+v) = (%+v, %v), want ok", rep, vOut, err)
	}

	// Availability ranking monotonicity matches Availability.Rank().
	avails := []forum.Availability{
		forum.AvailabilityAvailable,
		forum.AvailabilityDegraded,
		forum.AvailabilityBusy,
		forum.AvailabilityOffline,
	}
	for i := 0; i < len(avails)-1; i++ {
		if avails[i].Rank() <= avails[i+1].Rank() {
			t.Fatalf("expected rank(%s) > rank(%s)", avails[i], avails[i+1])
		}
	}
	if _, err := forum.ParseAvailability("bogus"); err == nil {
		t.Fatal("expected ParseAvailability(\"bogus\") to fail")
	}

	// Token validator rejects NBSP (U+00A0), em-space (U+2003), and DEL control chars.
	for _, bad := range []string{"", " lead", "trail ", "\u00a0nbsp", "em\u2003", "bell\x07", "del\x7f"} {
		tokRes, err := faritypes.TryValidateToken("peer_id", bad)
		if err != nil || tokRes.Ok {
			t.Fatalf("TryValidateToken(%q) = (%+v, %v), want rejected", bad, tokRes, err)
		}
	}

	// Fatal vs --skip-expired classification parity.
	if fatal, err := faritypes.TryIsFatalRejection("expired", true); err != nil || fatal {
		t.Fatalf("expected expired with skip_expired=true to be non-fatal, got (%v, %v)", fatal, err)
	}
	if fatal, err := faritypes.TryIsFatalRejection("rollback", true); err != nil || !fatal {
		t.Fatalf("expected rollback with skip_expired=true to be fatal, got (%v, %v)", fatal, err)
	}
}

func TestFariTrustPermissionParity(t *testing.T) {
	if mode, err := faritrust.TryPeerPermissionKind(false, 0); err != nil || mode != faritrust.PeerPermissionMode_Unrestricted() {
		t.Fatalf("omitted allowed_peers mode = (%+v, %v), want Unrestricted", mode, err)
	}
	if mode, err := faritrust.TryPeerPermissionKind(true, 0); err != nil || mode != faritrust.PeerPermissionMode_DenyAll() {
		t.Fatalf("empty allowed_peers mode = (%+v, %v), want DenyAll", mode, err)
	}
	if mode, err := faritrust.TryPeerPermissionKind(true, 2); err != nil || mode != faritrust.PeerPermissionMode_Allowlist() {
		t.Fatalf("non-empty allowed_peers mode = (%+v, %v), want Allowlist", mode, err)
	}

	// IssuerIDs deterministic sorted order matches TrustStore.IssuerIDs().
	issA := newTestIssuer(t, "issuer-zeta")
	issB := newTestIssuer(t, "issuer-alpha")
	ts := mustTrustStore(t,
		forum.TrustedIssuer{IssuerID: issA.id, PublicKey: forum.EncodePublicKey(issA.pub)},
		forum.TrustedIssuer{IssuerID: issB.id, PublicKey: forum.EncodePublicKey(issB.pub), AllowedPeers: []string{}},
	)
	ids := ts.IssuerIDs()
	if len(ids) != 2 || ids[0] != "issuer-alpha" || ids[1] != "issuer-zeta" {
		t.Fatalf("IssuerIDs() = %v, want [issuer-alpha issuer-zeta]", ids)
	}
}

func TestFariDirectoryUpsertSkewAndRankingParity(t *testing.T) {
	t0 := time.Date(2026, 12, 13, 12, 0, 0, 999999999, time.UTC)
	later, err := faridirectory.TryTsAddNanos(t0.Unix(), int64(t0.Nanosecond()), int64(2*time.Nanosecond))
	if err != nil {
		t.Fatalf("TryTsAddNanos: %v", err)
	}
	expectedLater := t0.Add(2 * time.Nanosecond)
	if later.F0 != expectedLater.Unix() || later.F1 != int64(expectedLater.Nanosecond()) {
		t.Fatalf("TryTsAddNanos rollover mismatch: got (%d, %d), want (%d, %d)",
			later.F0, later.F1, expectedLater.Unix(), expectedLater.Nanosecond())
	}

	// Verify sample Fari 5 ranking helper agrees with live Directory.Search().
	ok, err := faridirectory.TrySampleRankingTopPeer()
	if err != nil || !ok {
		t.Fatalf("TrySampleRankingTopPeer() = (%v, %v), want true", ok, err)
	}
}

func TestFariSampleSpecParity(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 123456789, time.UTC)
	ok, err := farisample.TryVerifySampleDatasetInvariants(now.Unix())
	if err != nil || !ok {
		t.Fatalf("TryVerifySampleDatasetInvariants() = (%v, %v), want true", ok, err)
	}
	ds, err := forum.BuildSampleDataset(now, true)
	if err != nil {
		t.Fatalf("BuildSampleDataset: %v", err)
	}
	spec, err := farisample.TryBuildSampleDatasetSpec(now.Unix(), int64(now.Nanosecond()))
	if err != nil {
		t.Fatalf("TryBuildSampleDatasetSpec: %v", err)
	}
	if len(ds.Trust.Issuers) != len(spec.Issuers) || len(ds.Directory.Listings) != len(spec.Listings) {
		t.Fatalf("BuildSampleDataset counts (%d issuers, %d listings) != farisample spec (%d, %d)",
			len(ds.Trust.Issuers), len(ds.Directory.Listings), len(spec.Issuers), len(spec.Listings))
	}
	if up, err := farisample.TrySamplePeerAlphaUpgrades(now.Unix()); err != nil || !up {
		t.Fatalf("TrySamplePeerAlphaUpgrades() = (%v, %v), want true", up, err)
	}
}
