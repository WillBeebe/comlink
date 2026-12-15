package agreement

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"

	"github.com/WillBeebe/comlink/internal/handset"
	"github.com/WillBeebe/nexum/v3/adapter"
	"github.com/WillBeebe/nexum/v3/nex"
)

func deterministicTestIdentity(t *testing.T, label string) (nex.Identity, nex.Public) {
	t.Helper()
	signSeed := sha256.Sum256([]byte(label + "/signing"))
	encSeed := sha256.Sum256([]byte(label + "/encryption"))
	encKey, err := ecdh.X25519().NewPrivateKey(encSeed[:])
	if err != nil {
		t.Fatalf("NewPrivateKey(%s): %v", label, err)
	}
	id := nex.Identity{
		Signing:    ed25519.NewKeyFromSeed(signSeed[:]),
		Encryption: encKey.Bytes(),
	}
	pub, err := id.Public()
	if err != nil {
		t.Fatalf("Public(%s): %v", label, err)
	}
	return id, pub
}

func TestWireGoldenConstants(t *testing.T) {
	checks := []struct {
		name string
		got  string
		want string
	}{
		{"magic", magic, "comlink-agreement-v1\n"},
		{"magicV2", magicV2, "comlink-agreement-v2\n"},
		{"magicV3", magicV3, "comlink-agreement-v3\n"},
		{"handset.ChunkMagic", handset.ChunkMagic, "comlink-agree-chunk-v1\n"},
		{"ackSignDomain", ackSignDomain, "comlink-agreement-ack/v1"},
		{"peerSyncHeader", peerSyncHeader, "COMLINKPEERSYNC1"},
	}
	for _, tc := range checks {
		if tc.got != tc.want {
			t.Errorf("%s = %q, want %q", tc.name, tc.got, tc.want)
		}
	}

	for _, prefix := range []string{"comlink-agreement-v1\n", "comlink-agreement-v2\n", "comlink-agreement-v3\n"} {
		if !IsEnvelope([]byte(prefix + "{}")) {
			t.Errorf("IsEnvelope(%q) = false, want true", prefix)
		}
	}
	if IsEnvelope([]byte("github.com/WillBeebe/comlink-agreement-v1\n{}")) {
		t.Error("IsEnvelope unexpectedly accepted legacy-prefixed input")
	}
	if !handset.IsChunk([]byte("comlink-agree-chunk-v1\n{}")) {
		t.Error("IsChunk(comlink-agree-chunk-v1\\n{}) = false, want true")
	}

	// Verify encode/SplitForWire/ack signing and comlink-causal-sod/v3 hashing use the exact literals.
	aliceID, alicePub := deterministicTestIdentity(t, "comlink/wire-golden/alice")
	bobID, bobPub := deterministicTestIdentity(t, "comlink/wire-golden/bob")
	_, revPub := deterministicTestIdentity(t, "comlink/wire-golden/rev")
	_, decPub := deterministicTestIdentity(t, "comlink/wire-golden/dec")

	dir := t.TempDir()
	alice, err := Open(filepath.Join(dir, "alice"), aliceID, "wire-golden")
	if err != nil {
		t.Fatal(err)
	}
	bob, err := Open(filepath.Join(dir, "bob"), bobID, "wire-golden")
	if err != nil {
		t.Fatal(err)
	}

	// v1 open + ackSignDomain check.
	_, openV1, err := alice.OpenAgreement(bobPub, "pin wire", "pinned", "wire/golden", "wg-nonce-1")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(openV1, []byte("comlink-agreement-v1\n")) {
		t.Fatalf("openV1 prefix = %q, want %q", openV1[:min(len(openV1), 24)], "comlink-agreement-v1\n")
	}
	ackV1, _, err := bob.IncomingWithAck(openV1, alicePub)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(ackV1, []byte("comlink-agreement-v1\n")) {
		t.Fatalf("ackV1 prefix = %q, want %q", ackV1[:min(len(ackV1), 24)], "comlink-agreement-v1\n")
	}
	decodedAck, err := decode(ackV1)
	if err != nil || decodedAck.Ack == nil {
		t.Fatalf("decode(ackV1) err=%v ack=%v", err, decodedAck.Ack)
	}
	if err := nex.Verify(bobPub, "comlink-agreement-ack/v1", *decodedAck.Ack, decodedAck.AckSignature); err != nil {
		t.Fatalf("ack signature failed canonical domain comlink-agreement-ack/v1: %v", err)
	}
	if err := nex.Verify(bobPub, "github.com/WillBeebe/comlink-agreement-ack/v1", *decodedAck.Ack, decodedAck.AckSignature); err == nil {
		t.Fatal("ack signature unexpectedly verified under legacy domain")
	}

	// v2 accord envelope prefix.
	accSpec := nex.AccordSpec{
		Version:      nex.AccordVersion,
		Nonce:        "wg-acc-1",
		Purpose:      "pin v2 wire",
		Scope:        "wire/golden",
		PolicyHash:   nex.Hash("policy"),
		Participants: []nex.Public{alicePub, bobPub},
		Roles: []nex.AccordRoleGrant{
			{ID: "r-a", Actor: alicePub.ID(), Scope: "wire/golden", Permissions: []nex.AccordPermission{nex.AccordPermitVote, nex.AccordPermitResolve}, Weight: 1, ExpiresAtHeight: 40, LimitsHash: nex.Hash("l")},
			{ID: "r-b", Actor: bobPub.ID(), Scope: "wire/golden", Permissions: []nex.AccordPermission{nex.AccordPermitVote}, Weight: 1, ExpiresAtHeight: 40, LimitsHash: nex.Hash("l")},
		},
		Options: []nex.AccordOption{
			{ID: "opt-a", Title: "A", Priority: 1, Binding: nex.OptionBinding{Kind: nex.BindingDisposition, Disposition: "continue", ActionHash: nex.Hash("a"), ParametersHash: nex.Hash("pa")}},
			{ID: "opt-b", Title: "B", Priority: 2, Binding: nex.OptionBinding{Kind: nex.BindingDisposition, Disposition: "hold", ActionHash: nex.Hash("b"), ParametersHash: nex.Hash("pb")}},
		},
		VoteByHeight:    30,
		ResolveByHeight: 40,
		Rules: nex.DecisionRules{
			BallotMode:             nex.BallotSingleChoice,
			BallotPrivacy:          nex.BallotPrivacyPublic,
			MinParticipationCount:  1,
			MinParticipationWeight: 1,
			MinApprovalCount:       1,
			MinApprovalWeight:      1,
			Veto:                   nex.VetoPolicy{Mode: nex.VetoDisabled},
			TieBreak:               nex.TieBreakDeadlock,
		},
		MaxEvents: 16,
	}
	_, openV2, err := alice.OpenAccord(accSpec)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(openV2, []byte("comlink-agreement-v2\n")) {
		t.Fatalf("openV2 prefix = %q, want %q", openV2[:min(len(openV2), 24)], "comlink-agreement-v2\n")
	}

	// v3 CausalSoD prefix and canonical domain "comlink-causal-sod/v3" (unexported literal in v3.go).
	bundle := nex.CausalSoDProofBundle{
		Actors: []nex.ActorIdentity{
			{ID: alicePub.ID(), PubKey: alicePub.Signing, ModelFamily: "gemini", ConvID: "c-w", ForkRootConvID: "c-w"},
			{ID: revPub.ID(), PubKey: revPub.Signing, ModelFamily: "anthropic", ConvID: "c-r", ForkRootConvID: "c-r"},
			{ID: decPub.ID(), PubKey: decPub.Signing, ModelFamily: "openai", ConvID: "c-d", ForkRootConvID: "c-d", IsCoordinator: true},
		},
		Stages: []nex.StageArtifactEvent{
			{StageID: "s-1", Generation: 1, WorkerID: alicePub.ID(), Reviewers: []string{revPub.ID()}, Deciders: []string{decPub.ID()}, ArtifactLineageID: "art-1"},
		},
		Policy: nex.CausalSoDPolicy{RequireCrossFamilyAllStages: true},
	}
	rec, sodEnv, err := alice.VerifyAndStoreCausalSoD("wg-sod-1", bundle, []nex.Public{alicePub, bobPub})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(sodEnv, []byte("comlink-agreement-v3\n")) {
		t.Fatalf("sodEnv prefix = %q, want %q", sodEnv[:min(len(sodEnv), 24)], "comlink-agreement-v3\n")
	}
	rawBundle, err := json.Marshal(bundle)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.New()
	h.Write([]byte("comlink-causal-sod/v3\x00"))
	h.Write(rawBundle)
	wantDigest := hex.EncodeToString(h.Sum(nil))
	if rec.Digest != wantDigest {
		t.Fatalf("CausalSoD digest = %s, want %s (domain comlink-causal-sod/v3)", rec.Digest, wantDigest)
	}
	if _, _, err := bob.IncomingWithAck(sodEnv, alicePub); err != nil {
		t.Fatalf("bob.IncomingWithAck(sodEnv): %v", err)
	}
	// Verify incomingCausalSoDLocked enforces the exact domain digest.
	lh := sha256.New()
	lh.Write([]byte("github.com/WillBeebe/comlink-causal-sod/v3\x00"))
	lh.Write(rawBundle)
	badEnv, err := encode(Envelope{
		Kind:        kindCausalSoD,
		ProtocolID:  "wg-sod-bad",
		CausalSoD:   &bundle,
		Sender:      alicePub,
		CommandHash: hex.EncodeToString(lh.Sum(nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := bob.IncomingWithAck(badEnv, alicePub); !errors.Is(err, adapter.ErrForeign) {
		t.Fatalf("mismatched causal-sod domain hash err = %v, want ErrForeign", err)
	}

	// Chunk prefix from SplitForWire on >60 KiB payload.
	frames, err := handset.SplitForWire(bytes.Repeat([]byte("x"), handset.SinglePacketMaxBytes+1))
	if err != nil {
		t.Fatal(err)
	}
	if len(frames) != 2 {
		t.Fatalf("len(frames) = %d, want 2", len(frames))
	}
	for i, f := range frames {
		if !bytes.HasPrefix(f, []byte("comlink-agree-chunk-v1\n")) {
			t.Fatalf("chunk %d prefix = %q, want %q", i, f[:min(len(f), 26)], "comlink-agree-chunk-v1\n")
		}
	}
}
