package agreement

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/WillBeebe/comlink/internal/handset"
	"github.com/WillBeebe/nexum/v3/adapter"
	"github.com/WillBeebe/nexum/v3/nex"
)

func newV3TestID(t *testing.T) (nex.Identity, nex.Public) {
	t.Helper()
	id, err := nex.NewIdentity()
	if err != nil {
		t.Fatalf("NewIdentity: %v", err)
	}
	pub, err := id.Public()
	if err != nil {
		t.Fatalf("Public: %v", err)
	}
	return id, pub
}

var (
	v3TestPaillierOnce sync.Once
	v3TestPaillierKey  *nex.SealedTallyKey
	v3TestPaillierErr  error
)

func getTestSealedTallyKey(t *testing.T) *nex.SealedTallyKey {
	t.Helper()
	v3TestPaillierOnce.Do(func() {
		v3TestPaillierKey, v3TestPaillierErr = nex.NewSealedTallyKey(3072)
	})
	if v3TestPaillierErr != nil {
		t.Fatalf("NewSealedTallyKey(3072): %v", v3TestPaillierErr)
	}
	return v3TestPaillierKey
}

func makeV3Option(id, title string, prio uint32) nex.AccordOption {
	return nex.AccordOption{
		ID:       id,
		Title:    title,
		Priority: prio,
		Binding: nex.OptionBinding{
			Kind:        nex.BindingDisposition,
			Disposition: "continue",
			ActionHash:  nex.Hash("action:" + id),
		},
	}
}

func deliverV3ViaChunking(t *testing.T, from, to *Session, raw []byte) {
	t.Helper()
	frames, err := handset.SplitForWire(raw)
	if err != nil {
		t.Fatalf("SplitForWire: %v", err)
	}
	asm := handset.NewChunkAssembler()
	var assembled []byte
	for _, fr := range frames {
		if handset.IsChunk(fr) {
			res, complete, aerr := asm.Feed(fr)
			if aerr != nil {
				t.Fatalf("ChunkAssembler.Feed: %v", aerr)
			}
			if complete {
				assembled = res
			}
		} else {
			assembled = fr
		}
	}
	if assembled == nil {
		t.Fatal("failed to reassemble wire message")
	}
	if !IsEnvelope(assembled) {
		t.Fatal("IsEnvelope returned false for reassembled v3 envelope")
	}
	ackRaw, _, err := to.IncomingWithAck(assembled, from.self)
	if err != nil {
		t.Fatalf("to.IncomingWithAck: %v", err)
	}
	if len(ackRaw) == 0 {
		t.Fatal("expected non-empty signed ack envelope")
	}
	if _, ackOnly, err := from.IncomingWithAck(ackRaw, to.self); err != nil || !ackOnly {
		t.Fatalf("from.IncomingWithAck(ack) err=%v ackOnly=%v", err, ackOnly)
	}
}

func TestV3TwoPhaseSealedAccordEndToEndAndBackwardCompat(t *testing.T) {
	dir := t.TempDir()
	aliceID, alicePub := newV3TestID(t)
	bobID, bobPub := newV3TestID(t)
	carolID, carolPub := newV3TestID(t)
	outsiderID, _ := newV3TestID(t)

	aliceProfile := filepath.Join(dir, "alice")
	alice, err := Open(aliceProfile, aliceID, "acme")
	if err != nil {
		t.Fatal(err)
	}
	bob, err := Open(filepath.Join(dir, "bob"), bobID, "acme")
	if err != nil {
		t.Fatal(err)
	}
	carol, err := Open(filepath.Join(dir, "carol"), carolID, "acme")
	if err != nil {
		t.Fatal(err)
	}
	outsider, err := Open(filepath.Join(dir, "outsider"), outsiderID, "acme")
	if err != nil {
		t.Fatal(err)
	}

	tallyKey := getTestSealedTallyKey(t)
	if err := alice.SaveTwoPhaseSealedKey("accord-tp-1", tallyKey); err != nil {
		t.Fatalf("SaveTwoPhaseSealedKey: %v", err)
	}

	spec := nex.TwoPhaseSealedAccordSpec{
		AccordID:            "accord-tp-1",
		Nonce:               "tp-nonce-1",
		Purpose:             "Nexum v3 adopt gate",
		Scope:               "release/v3",
		Participants:        []nex.Public{alicePub, bobPub, carolPub},
		AuthorizedProposers: []string{alicePub.ID(), bobPub.ID()},
		FreezeAuthority:     alicePub.ID(),
		TallyAuthority:      alicePub.ID(),
		PaillierPublicKey:   tallyKey.PublicKey(),
		Voters: []nex.TwoPhaseVoter{
			{Actor: bobPub.ID(), Weight: 2, DomainRoles: []string{"verifier"}},
			{Actor: carolPub.ID(), Weight: 3, DomainRoles: []string{"maintainer"}},
		},
		MinProposals: 2,
		MaxOptions:   4,
		BallotMode:   nex.BallotSingleChoice,
		TieBreak:     nex.TieBreakLexicographicID,
	}

	view, openEnv, err := alice.OpenTwoPhaseAccord(spec)
	if err != nil {
		t.Fatalf("OpenTwoPhaseAccord: %v", err)
	}
	if !bytes.HasPrefix(openEnv, []byte(magicV3)) {
		t.Fatalf("expected %q prefix, got %q", magicV3, string(openEnv[:min(len(openEnv), 24)]))
	}
	if view.Phase != nex.TwoPhaseOpenProposals {
		t.Fatalf("phase = %s, want %s", view.Phase, nex.TwoPhaseOpenProposals)
	}

	// Non-participant MUST fail closed.
	if _, _, err := outsider.IncomingWithAck(openEnv, alicePub); !errors.Is(err, adapter.ErrForeign) {
		t.Fatalf("outsider open err = %v, want ErrForeign", err)
	}

	deliverV3ViaChunking(t, alice, bob, openEnv)
	deliverV3ViaChunking(t, alice, carol, openEnv)

	// Phase 1 proposals from alice (seq 1) and bob (seq 2).
	_, prop1Env, err := alice.ProposeTwoPhaseOption("accord-tp-1", makeV3Option("opt-a", "Fast Path", 1), 100)
	if err != nil {
		t.Fatalf("ProposeTwoPhaseOption(opt-a): %v", err)
	}
	deliverV3ViaChunking(t, alice, bob, prop1Env)
	deliverV3ViaChunking(t, alice, carol, prop1Env)

	_, prop2Env, err := bob.ProposeTwoPhaseOption("accord-tp-1", makeV3Option("opt-b", "Full Race Gate", 2), 110)
	if err != nil {
		t.Fatalf("ProposeTwoPhaseOption(opt-b): %v", err)
	}
	deliverV3ViaChunking(t, bob, alice, prop2Env)
	deliverV3ViaChunking(t, bob, carol, prop2Env)

	// Freeze proposals atomically.
	view, freezeEnv, err := alice.FreezeTwoPhaseProposals("accord-tp-1", 120)
	if err != nil {
		t.Fatalf("FreezeTwoPhaseProposals: %v", err)
	}
	if view.Phase != nex.TwoPhaseSealedVoting || view.FreezeCommitment == "" {
		t.Fatalf("post-freeze view = %+v", view)
	}

	// Post-freeze proposal MUST fail closed.
	if _, _, err := alice.ProposeTwoPhaseOption("accord-tp-1", makeV3Option("opt-late", "Sneak Option", 3), 125); !errors.Is(err, nex.ErrTwoPhasePhase) {
		t.Fatalf("post-freeze propose err = %v, want ErrTwoPhasePhase", err)
	}

	// Tampered Freeze commitment sent over wire MUST fail closed.
	badFreezeRaw := bytes.Replace(freezeEnv, []byte("Full Race Gate"), []byte("Tampered Title"), 1)
	if _, _, err := bob.IncomingWithAck(badFreezeRaw, alicePub); err == nil {
		t.Fatal("tampered freeze envelope unexpectedly accepted")
	}

	deliverV3ViaChunking(t, alice, bob, freezeEnv)
	deliverV3ViaChunking(t, alice, carol, freezeEnv)

	// Phase 2 sealed ballots from bob & carol -> opt-b wins (both approve opt-b).
	ratHash := nex.Hash("v3-rationale")
	_, ballotBobEnv, err := bob.VoteTwoPhaseSealed("accord-tp-1", map[string]nex.BallotPosition{
		"opt-a": nex.BallotDissent,
		"opt-b": nex.BallotApprove,
	}, ratHash, 130)
	if err != nil {
		t.Fatalf("bob VoteTwoPhaseSealed: %v", err)
	}
	// Equivocation (bob voting twice) MUST fail closed.
	if _, _, err := bob.VoteTwoPhaseSealed("accord-tp-1", map[string]nex.BallotPosition{
		"opt-a": nex.BallotApprove,
		"opt-b": nex.BallotDissent,
	}, ratHash, 131); !errors.Is(err, nex.ErrTwoPhaseEquivocation) {
		t.Fatalf("bob equivocation err = %v, want ErrTwoPhaseEquivocation", err)
	}
	deliverV3ViaChunking(t, bob, alice, ballotBobEnv)
	deliverV3ViaChunking(t, bob, carol, ballotBobEnv)

	_, ballotCarolEnv, err := carol.VoteTwoPhaseSealed("accord-tp-1", map[string]nex.BallotPosition{
		"opt-a": nex.BallotAbstain,
		"opt-b": nex.BallotApprove,
	}, ratHash, 135)
	if err != nil {
		t.Fatalf("carol VoteTwoPhaseSealed: %v", err)
	}
	deliverV3ViaChunking(t, carol, alice, ballotCarolEnv)
	deliverV3ViaChunking(t, carol, bob, ballotCarolEnv)

	// Tally using persisted sealed key (tallyKey=nil loads from encrypted .v3 store!).
	view, tallyEnv, err := alice.TallyTwoPhaseAccord("accord-tp-1", nil, 150)
	if err != nil {
		t.Fatalf("TallyTwoPhaseAccord: %v", err)
	}
	if view.Phase != nex.TwoPhaseTallied || view.WinningOptionID != "opt-b" {
		t.Fatalf("tally view = %+v, want winner opt-b", view)
	}
	deliverV3ViaChunking(t, alice, bob, tallyEnv)
	deliverV3ViaChunking(t, alice, carol, tallyEnv)

	for name, sess := range map[string]*Session{"bob": bob, "carol": carol} {
		v, err := sess.ViewTwoPhaseAccord("accord-tp-1")
		if err != nil || v.Phase != nex.TwoPhaseTallied || v.WinningOptionID != "opt-b" {
			t.Fatalf("%s ViewTwoPhaseAccord err=%v view=%+v", name, err, v)
		}
		b, err := sess.ExportTwoPhaseBundle("accord-tp-1")
		if err != nil {
			t.Fatalf("%s ExportTwoPhaseBundle: %v", name, err)
		}
		if err := nex.VerifyTwoPhaseSealedAccord(b); err != nil {
			t.Fatalf("%s VerifyTwoPhaseSealedAccord: %v", name, err)
		}
	}

	// Convergence check: all originated v3 steps have been acknowledged by peers (PendingV3Envelopes == 0).
	for _, pair := range []struct {
		from, to *Session
		toPub    nex.Public
	}{
		{alice, bob, bobPub},
		{alice, carol, carolPub},
		{bob, alice, alicePub},
		{bob, carol, carolPub},
		{carol, alice, alicePub},
		{carol, bob, bobPub},
	} {
		pend, perr := pair.from.PendingV3Envelopes(pair.toPub.ID(), "accord-tp-1")
		if perr != nil || len(pend) != 0 {
			t.Fatalf("%s->%s pending v3 envelopes = %d, err=%v", pair.from.self.ID()[:8], pair.toPub.ID()[:8], len(pend), perr)
		}
	}

	// Restart persistence check: reopening alice profile recovers finalized accord & v1 compat.
	aliceReopened, err := Open(aliceProfile, aliceID, "acme")
	if err != nil {
		t.Fatalf("reopen alice: %v", err)
	}
	vReopened, err := aliceReopened.ViewTwoPhaseAccord("accord-tp-1")
	if err != nil || vReopened.Phase != nex.TwoPhaseTallied || vReopened.WinningOptionID != "opt-b" {
		t.Fatalf("reopened view = %+v, err=%v", vReopened, err)
	}

	// Verify comlink-agreement-v1 continues working seamlessly in same Session.
	_, v1Open, err := aliceReopened.OpenAgreement(bobPub, "ship check", "accepted", "compat/v1", "v1-nonce")
	if err != nil {
		t.Fatalf("v1 OpenAgreement after v3: %v", err)
	}
	if !bytes.HasPrefix(v1Open, []byte(magic)) {
		t.Fatalf("expected %q prefix for v1 envelope", magic)
	}
	if _, _, err := bob.IncomingWithAck(v1Open, alicePub); err != nil {
		t.Fatalf("bob v1 IncomingWithAck: %v", err)
	}
}

func TestV3TwoPhaseThresholdAccordChaumPedersenAndTamper(t *testing.T) {
	dir := t.TempDir()
	a0ID, a0Pub := newV3TestID(t)
	a1ID, a1Pub := newV3TestID(t)
	a2ID, a2Pub := newV3TestID(t)

	auths := []nex.Public{a0Pub, a1Pub, a2Pub}
	dist, err := nex.NewThresholdKeyDistribution(3072, 2, auths)
	if err != nil {
		t.Fatalf("NewThresholdKeyDistribution: %v", err)
	}
	defer dist.WipeShares()

	s0, err := Open(filepath.Join(dir, "a0"), a0ID, "acme")
	if err != nil {
		t.Fatal(err)
	}
	s1, err := Open(filepath.Join(dir, "a1"), a1ID, "acme")
	if err != nil {
		t.Fatal(err)
	}
	s2, err := Open(filepath.Join(dir, "a2"), a2ID, "acme")
	if err != nil {
		t.Fatal(err)
	}

	spec := nex.TwoPhaseSealedAccordSpec{
		AccordID:             "accord-thresh-v3",
		Nonce:                "thresh-nonce-1",
		Purpose:              "Threshold 2-of-3 v3 governance",
		Scope:                "swarm/release",
		Participants:         auths,
		AuthorizedProposers:  []string{a0Pub.ID()},
		FreezeAuthority:      a0Pub.ID(),
		TallyAuthority:       a0Pub.ID(),
		PaillierPublicKey:    dist.PublicKey.NBytes(),
		ThresholdPublicKey:   dist.PublicKey,
		ThresholdAuthorities: dist.Authorities,
		Voters: []nex.TwoPhaseVoter{
			{Actor: a1Pub.ID(), Weight: 2, DomainRoles: []string{"witness"}},
			{Actor: a2Pub.ID(), Weight: 1, DomainRoles: []string{"worker"}},
		},
		MinProposals: 2,
		MaxOptions:   3,
		BallotMode:   nex.BallotSingleChoice,
		TieBreak:     nex.TieBreakLexicographicID,
	}

	_, openEnv, err := s0.OpenTwoPhaseAccord(spec)
	if err != nil {
		t.Fatalf("OpenTwoPhaseAccord(threshold): %v", err)
	}
	deliverV3ViaChunking(t, s0, s1, openEnv)
	deliverV3ViaChunking(t, s0, s2, openEnv)

	_, p1Env, err := s0.ProposeTwoPhaseOption("accord-thresh-v3", makeV3Option("cand-x", "Ship", 1), 100)
	if err != nil {
		t.Fatal(err)
	}
	_, p2Env, err := s0.ProposeTwoPhaseOption("accord-thresh-v3", makeV3Option("cand-y", "Hold", 2), 110)
	if err != nil {
		t.Fatal(err)
	}
	for _, env := range [][]byte{p1Env, p2Env} {
		deliverV3ViaChunking(t, s0, s1, env)
		deliverV3ViaChunking(t, s0, s2, env)
	}

	_, freezeEnv, err := s0.FreezeTwoPhaseProposals("accord-thresh-v3", 120)
	if err != nil {
		t.Fatal(err)
	}
	deliverV3ViaChunking(t, s0, s1, freezeEnv)
	deliverV3ViaChunking(t, s0, s2, freezeEnv)

	ratHash := nex.Hash("thresh-rationale")
	_, b1Env, err := s1.VoteTwoPhaseSealed("accord-thresh-v3", map[string]nex.BallotPosition{
		"cand-x": nex.BallotApprove,
		"cand-y": nex.BallotDissent,
	}, ratHash, 130)
	if err != nil {
		t.Fatal(err)
	}
	deliverV3ViaChunking(t, s1, s0, b1Env)
	deliverV3ViaChunking(t, s1, s2, b1Env)

	_, b2Env, err := s2.VoteTwoPhaseSealed("accord-thresh-v3", map[string]nex.BallotPosition{
		"cand-x": nex.BallotApprove,
		"cand-y": nex.BallotDissent,
	}, ratHash, 135)
	if err != nil {
		t.Fatal(err)
	}
	deliverV3ViaChunking(t, s2, s0, b2Env)
	deliverV3ViaChunking(t, s2, s1, b2Env)

	// Prepare homomorphic ciphertext aggregate snapshot on s0 and transmit to a1 & a2.
	snap, snapEnv, err := s0.PrepareTwoPhaseThresholdSnapshot("accord-thresh-v3")
	if err != nil {
		t.Fatalf("PrepareTwoPhaseThresholdSnapshot: %v", err)
	}
	deliverV3ViaChunking(t, s0, s1, snapEnv)
	deliverV3ViaChunking(t, s0, s2, snapEnv)

	// Authority 0 computes partial #1.
	_, _, part0Env, err := s0.ComputeTwoPhaseThresholdPartial("accord-thresh-v3", snap, dist, 150)
	if err != nil {
		t.Fatalf("ComputeTwoPhaseThresholdPartial(a0): %v", err)
	}
	deliverV3ViaChunking(t, s0, s1, part0Env)

	// Adversarial check 1: <t partials MUST fail closed (ErrThresholdQuorum).
	if _, _, _, err := s0.FinalizeTwoPhaseThresholdTally("accord-thresh-v3", 0); !errors.Is(err, nex.ErrThresholdQuorum) {
		t.Fatalf("quorum <t finalize err = %v, want ErrThresholdQuorum", err)
	}

	// Authority 1 computes partial #2 from dist (takes share and wipes after computing).
	part1, _, part1Env, err := s1.ComputeTwoPhaseThresholdPartial("accord-thresh-v3", snap, dist, 160)
	if err != nil {
		t.Fatalf("ComputeTwoPhaseThresholdPartial(a1): %v", err)
	}

	// Adversarial check 2: Corrupted Chaum-Pedersen ZK proof (even validly re-signed by a1ID!) MUST fail closed!
	badPart := part1
	badOpts := make([]nex.TwoPhaseThresholdOptionPartialShare, len(part1.Options))
	copy(badOpts, part1.Options)
	badOpts[0].ApproveCountShare.Proof.Z = append([]byte(nil), part1.Options[0].ApproveCountShare.Proof.Z...)
	badOpts[0].ApproveCountShare.Proof.Z[0] ^= 0xff
	badPart.Options = badOpts
	rawBad, _ := json.Marshal(struct {
		AccordID               string                                    `json:"accord_id"`
		SpecDigest             string                                    `json:"spec_digest"`
		FreezeCommitmentDigest string                                    `json:"freeze_commitment_digest"`
		AggregateDigest        string                                    `json:"aggregate_digest"`
		AuthorityIndex         int                                       `json:"authority_index"`
		AuthorityActor         string                                    `json:"authority_actor"`
		CreatedAt              int64                                     `json:"created_at"`
		Options                []nex.TwoPhaseThresholdOptionPartialShare `json:"options"`
	}{
		AccordID:               badPart.AccordID,
		SpecDigest:             badPart.SpecDigest,
		FreezeCommitmentDigest: badPart.FreezeCommitmentDigest,
		AggregateDigest:        badPart.AggregateDigest,
		AuthorityIndex:         badPart.AuthorityIndex,
		AuthorityActor:         badPart.AuthorityActor,
		CreatedAt:              badPart.CreatedAt,
		Options:                badPart.Options,
	})
	sumBad := sha256.Sum256(rawBad)
	msgBad := append([]byte(nex.TwoPhaseThresholdPartialSignDomain), sumBad[:]...)
	badPart.Signature = ed25519.Sign(a1ID.Signing, msgBad)
	if _, _, err := s2.SubmitTwoPhaseThresholdPartial("accord-thresh-v3", snap, badPart); !errors.Is(err, nex.ErrThresholdPartialProof) {
		t.Fatalf("corrupted Chaum-Pedersen partial err = %v, want ErrThresholdPartialProof", err)
	}
	badCmdHash, _ := hashV3Object(nex.TwoPhaseThresholdPartialSignDomain, badPart)
	badWireRaw, _ := encode(Envelope{
		Kind:            kindTwoPhaseThresholdPartial,
		ProtocolID:      "accord-thresh-v3",
		TwoPhaseSnap:    &snap,
		TwoPhasePartial: &badPart,
		Sender:          a1Pub,
		CommandHash:     badCmdHash,
	})
	if _, _, err := s2.IncomingWithAck(badWireRaw, a1Pub); !errors.Is(err, nex.ErrThresholdPartialProof) {
		t.Fatalf("corrupted Chaum-Pedersen wire partial err = %v, want ErrThresholdPartialProof", err)
	}

	// Send valid part1 over wire (may exceed 60 KiB, verifying chunking too!).
	deliverV3ViaChunking(t, s1, s0, part1Env)
	deliverV3ViaChunking(t, s1, s2, part1Env)

	// Finalize (2,3)-threshold tally on s0 (talliedAt=0 deterministically derives max(CreatedAt)=160).
	tb, tView, tallyEnv, err := s0.FinalizeTwoPhaseThresholdTally("accord-thresh-v3", 0)
	if err != nil {
		t.Fatalf("FinalizeTwoPhaseThresholdTally: %v", err)
	}
	if tView.WinningOptionID != "cand-x" || tb.ThresholdTally.TalliedAt != 160 {
		t.Fatalf("unexpected threshold result winner=%q talliedAt=%d", tView.WinningOptionID, tb.ThresholdTally.TalliedAt)
	}
	deliverV3ViaChunking(t, s0, s1, tallyEnv)
	deliverV3ViaChunking(t, s0, s2, tallyEnv)

	for name, sess := range map[string]*Session{"s1": s1, "s2": s2} {
		exp, err := sess.ExportTwoPhaseThresholdBundle("accord-thresh-v3")
		if err != nil {
			t.Fatalf("%s ExportTwoPhaseThresholdBundle: %v", name, err)
		}
		if err := nex.VerifyTwoPhaseThresholdAccord(exp); err != nil {
			t.Fatalf("%s VerifyTwoPhaseThresholdAccord: %v", name, err)
		}
	}
}

func TestV3CausalSoDProofBundleEndToEndAndAdversarial(t *testing.T) {
	dir := t.TempDir()
	aliceID, alicePub := newV3TestID(t)
	bobID, bobPub := newV3TestID(t)

	alice, err := Open(filepath.Join(dir, "alice"), aliceID, "acme")
	if err != nil {
		t.Fatal(err)
	}
	bobProfile := filepath.Join(dir, "bob")
	bob, err := Open(bobProfile, bobID, "acme")
	if err != nil {
		t.Fatal(err)
	}

	_, revPub := newV3TestID(t)
	_, decPub := newV3TestID(t)

	validBundle := nex.CausalSoDProofBundle{
		Actors: []nex.ActorIdentity{
			{ID: alicePub.ID(), PubKey: alicePub.Signing, ModelFamily: "gemini", ConvID: "conv-w", ForkRootConvID: "conv-w"},
			{ID: revPub.ID(), PubKey: revPub.Signing, ModelFamily: "anthropic", ConvID: "conv-r", ForkRootConvID: "conv-r"},
			{ID: decPub.ID(), PubKey: decPub.Signing, ModelFamily: "openai", ConvID: "conv-d", ForkRootConvID: "conv-d", IsCoordinator: true},
		},
		Stages: []nex.StageArtifactEvent{
			{
				StageID:           "stage-impl",
				Generation:        1,
				WorkerID:          alicePub.ID(),
				Reviewers:         []string{revPub.ID()},
				Deciders:          []string{decPub.ID()},
				ArtifactLineageID: "art-1",
			},
		},
		Policy: nex.CausalSoDPolicy{RequireCrossFamilyAllStages: true},
	}

	rec, sodEnv, err := alice.VerifyAndStoreCausalSoD("sod-proof-1", validBundle, []nex.Public{alicePub, bobPub})
	if err != nil {
		t.Fatalf("VerifyAndStoreCausalSoD(valid): %v", err)
	}
	if rec.StageCount != 1 || rec.ActorCount != 3 || !bytes.HasPrefix(sodEnv, []byte(magicV3)) {
		t.Fatalf("unexpected CausalSoD record/envelope: %+v", rec)
	}
	deliverV3ViaChunking(t, alice, bob, sodEnv)

	bobReopened, err := Open(bobProfile, bobID, "acme")
	if err != nil {
		t.Fatalf("reopen bob: %v", err)
	}
	gotBob, err := bobReopened.GetCausalSoD("sod-proof-1")
	if err != nil || gotBob.Digest != rec.Digest {
		t.Fatalf("bob GetCausalSoD err=%v rec=%+v", err, gotBob)
	}

	// Adversarial: Fork-tainted reviewer MUST fail closed!
	forkBundle := validBundle
	forkBundle.Actors = []nex.ActorIdentity{
		{ID: alicePub.ID(), PubKey: alicePub.Signing, ModelFamily: "gemini", ConvID: "conv-w", ForkRootConvID: "conv-root-shared"},
		{ID: revPub.ID(), PubKey: revPub.Signing, ModelFamily: "anthropic", ConvID: "conv-r", ForkSourceConvID: "conv-w", ForkRootConvID: "conv-root-shared"},
		{ID: decPub.ID(), PubKey: decPub.Signing, ModelFamily: "openai", ConvID: "conv-d", ForkRootConvID: "conv-d", IsCoordinator: true},
	}
	if _, _, err := alice.VerifyAndStoreCausalSoD("sod-fork-bad", forkBundle, nil); !errors.Is(err, nex.ErrForkTaintViolation) {
		t.Fatalf("fork-tainted bundle err = %v, want ErrForkTaintViolation", err)
	}

	// Adversarial: Anti-Dissent-to-Seize violation (blocking dissenter writing downstream remediation).
	seizeBundle := nex.CausalSoDProofBundle{
		Actors: validBundle.Actors,
		Stages: []nex.StageArtifactEvent{
			{
				StageID:            "s1",
				Generation:         1,
				WorkerID:           alicePub.ID(),
				Reviewers:          []string{revPub.ID()},
				BlockingDissenters: []string{revPub.ID()},
			},
			{
				StageID:        "s2",
				Generation:     2,
				WorkerID:       revPub.ID(),
				ParentStageIDs: []string{"s1"},
				Reviewers:      []string{decPub.ID()},
			},
		},
	}
	if _, _, err := alice.VerifyAndStoreCausalSoD("sod-seize-bad", seizeBundle, nil); !errors.Is(err, nex.ErrDissentSeizeViolation) {
		t.Fatalf("dissent-seize bundle err = %v, want ErrDissentSeizeViolation", err)
	}
}

func TestV3StreamingWorkReportSealSignedAndAdversarial(t *testing.T) {
	dir := t.TempDir()
	workerID, workerPub := newV3TestID(t)
	verID, verPub := newV3TestID(t)

	workerSess, err := Open(filepath.Join(dir, "worker"), workerID, "acme")
	if err != nil {
		t.Fatal(err)
	}
	verProfile := filepath.Join(dir, "verifier")
	verSess, err := Open(verProfile, verID, "acme")
	if err != nil {
		t.Fatal(err)
	}

	rep, err := nex.NewStreamingWorkReport("task-stream-v3", 1, workerPub.ID())
	if err != nil {
		t.Fatalf("NewStreamingWorkReport: %v", err)
	}
	baseTS := time.Date(2026, 12, 10, 2, 0, 0, 0, time.UTC)
	if _, err := rep.AppendCheckpoint(workerID, []byte("chunk-1-diff"), "init diff", baseTS); err != nil {
		t.Fatal(err)
	}
	if _, err := rep.AppendCheckpoint(workerID, []byte("chunk-2-tests"), "tests pass", baseTS.Add(time.Second)); err != nil {
		t.Fatal(err)
	}

	// Adversarial check 1: Unsealed report MUST fail closed!
	unsealed := *rep
	if _, _, err := workerSess.VerifyAndStoreStreamingReport(workerPub, unsealed, nil); !errors.Is(err, nex.ErrStreamingSealIntegrity) {
		t.Fatalf("unsealed report err = %v, want ErrStreamingSealIntegrity", err)
	}

	// Sign seal strictly with SealSigned.
	rootDigest, err := rep.SealSigned(workerID, "all tests green")
	if err != nil {
		t.Fatalf("SealSigned: %v", err)
	}

	// Adversarial check 2: Stripping SealSignature (unsigned seal) MUST fail closed!
	unsignedSeal := *rep
	unsignedSeal.SealSignature = nil
	if _, _, err := workerSess.VerifyAndStoreStreamingReport(workerPub, unsignedSeal, nil); !errors.Is(err, nex.ErrStreamingSealIntegrity) {
		t.Fatalf("unsigned seal err = %v, want ErrStreamingSealIntegrity", err)
	}

	// Adversarial check 3: Corrupted checkpoint payload MUST fail closed!
	tampered := *rep
	tampered.Checkpoints = append([]nex.WorkCheckpoint(nil), rep.Checkpoints...)
	tampered.Checkpoints[0].ChunkBytes = []byte("forged-diff")
	if _, _, err := workerSess.VerifyAndStoreStreamingReport(workerPub, tampered, nil); !errors.Is(err, nex.ErrStreamingChunkDigest) {
		t.Fatalf("corrupted chunk err = %v, want ErrStreamingChunkDigest", err)
	}

	rec, streamEnv, err := workerSess.VerifyAndStoreStreamingReport(workerPub, *rep, []nex.Public{workerPub, verPub})
	if err != nil {
		t.Fatalf("VerifyAndStoreStreamingReport: %v", err)
	}
	if rec.SealedRootDigest != rootDigest || rec.CheckpointCount != 2 || !bytes.HasPrefix(streamEnv, []byte(magicV3)) {
		t.Fatalf("unexpected streaming record: %+v", rec)
	}

	deliverV3ViaChunking(t, workerSess, verSess, streamEnv)

	verReopened, err := Open(verProfile, verID, "acme")
	if err != nil {
		t.Fatal(err)
	}
	got, err := verReopened.GetStreamingReport("task-stream-v3")
	if err != nil || got.SealedRootDigest != rootDigest || got.FinalSummary != "all tests green" {
		t.Fatalf("reopened GetStreamingReport err=%v got=%+v", err, got)
	}
}

func TestV3EnvelopeValidationAndStoreTamperFailsClosed(t *testing.T) {
	dir := t.TempDir()
	id, pub := newV3TestID(t)
	profile := filepath.Join(dir, "tamper")
	sess, err := Open(profile, id, "acme")
	if err != nil {
		t.Fatal(err)
	}

	rep, _ := nex.NewStreamingWorkReport("task-tamp-1", 1, pub.ID())
	_, _ = rep.AppendCheckpoint(id, []byte("ok"), "step1", time.Now().UTC())
	_, _ = rep.SealSigned(id, "done")
	if _, _, err := sess.VerifyAndStoreStreamingReport(pub, *rep, nil); err != nil {
		t.Fatal(err)
	}

	// Cross-version smuggling test: wrap v3 kind under v2 header.
	smuggledBody, _ := json.Marshal(Envelope{
		Version:         versionV2,
		Kind:            kindStreamingReport,
		ProtocolID:      "task-tamp-1",
		StreamingReport: rep,
		WorkerPub:       &pub,
		Sender:          pub,
		CommandHash:     rep.SealedRootDigest,
	})
	if _, err := decode(append([]byte(magicV2), smuggledBody...)); !errors.Is(err, adapter.ErrForeign) {
		t.Fatalf("smuggled v3 under v2 err = %v, want ErrForeign", err)
	}
	// Ensure plain ed25519 signature helper compiles cleanly with CausalSoD check if needed.
	_ = ed25519.PublicKeySize

	// Corrupt one .sync file in .v3 and confirm Open fails closed.
	v3Dir := profile + ".v3"
	entries, err := os.ReadDir(v3Dir)
	if err != nil {
		t.Fatal(err)
	}
	corrupted := false
	for _, ent := range entries {
		if filepath.Ext(ent.Name()) == ".sync" {
			p := filepath.Join(v3Dir, ent.Name())
			raw, _ := os.ReadFile(p)
			if len(raw) > 4 {
				raw[len(raw)-1] ^= 0xff
				_ = os.WriteFile(p, raw, 0600)
				corrupted = true
				break
			}
		}
	}
	if !corrupted {
		t.Fatal("expected at least one .v3/*.sync file")
	}
	if _, err := Open(profile, id, "acme"); err == nil {
		t.Fatal("reopening corrupted .v3 store succeeded; expected failure")
	}
}

func TestV3TwoPhaseTallyAntiEquivocationAndCensorshipFailsClosed(t *testing.T) {
	dir := t.TempDir()
	aliceID, alicePub := newV3TestID(t)
	bobID, bobPub := newV3TestID(t)
	carolID, carolPub := newV3TestID(t)

	alice, err := Open(filepath.Join(dir, "alice"), aliceID, "acme")
	if err != nil {
		t.Fatal(err)
	}
	bob, err := Open(filepath.Join(dir, "bob"), bobID, "acme")
	if err != nil {
		t.Fatal(err)
	}
	carol, err := Open(filepath.Join(dir, "carol"), carolID, "acme")
	if err != nil {
		t.Fatal(err)
	}

	tallyKey := getTestSealedTallyKey(t)
	spec := nex.TwoPhaseSealedAccordSpec{
		AccordID:            "accord-equiv-v3",
		Nonce:               "equiv-nonce-1",
		Purpose:             "Anti-equivocation check",
		Scope:               "release/v3",
		Participants:        []nex.Public{alicePub, bobPub, carolPub},
		AuthorizedProposers: []string{alicePub.ID()},
		FreezeAuthority:     alicePub.ID(),
		TallyAuthority:      alicePub.ID(),
		PaillierPublicKey:   tallyKey.PublicKey(),
		Voters: []nex.TwoPhaseVoter{
			{Actor: bobPub.ID(), Weight: 1},
			{Actor: carolPub.ID(), Weight: 2},
		},
		MinProposals: 2,
		MaxOptions:   3,
		BallotMode:   nex.BallotSingleChoice,
		TieBreak:     nex.TieBreakLexicographicID,
	}

	// Open, propose, and freeze on Alice & Bob cleanly.
	_, openEnv, err := alice.OpenTwoPhaseAccord(spec)
	if err != nil {
		t.Fatal(err)
	}
	deliverV3ViaChunking(t, alice, bob, openEnv)
	deliverV3ViaChunking(t, alice, carol, openEnv)

	opt1 := makeV3Option("opt-a", "Choice A", 1)
	opt2 := makeV3Option("opt-b", "Choice B", 2)
	_, p1Env, err := alice.ProposeTwoPhaseOption("accord-equiv-v3", opt1, 100)
	if err != nil {
		t.Fatal(err)
	}
	_, p2Env, err := alice.ProposeTwoPhaseOption("accord-equiv-v3", opt2, 110)
	if err != nil {
		t.Fatal(err)
	}
	for _, env := range [][]byte{p1Env, p2Env} {
		deliverV3ViaChunking(t, alice, bob, env)
		deliverV3ViaChunking(t, alice, carol, env)
	}
	_, freezeEnv, err := alice.FreezeTwoPhaseProposals("accord-equiv-v3", 120)
	if err != nil {
		t.Fatal(err)
	}
	deliverV3ViaChunking(t, alice, bob, freezeEnv)
	deliverV3ViaChunking(t, alice, carol, freezeEnv)

	// Bob votes opt-a (wt 1); Carol votes opt-b (wt 2). Both reach Bob.
	rat := nex.Hash("equiv-rat")
	_, bobBallotEnv, err := bob.VoteTwoPhaseSealed("accord-equiv-v3", map[string]nex.BallotPosition{
		"opt-a": nex.BallotApprove,
		"opt-b": nex.BallotDissent,
	}, rat, 130)
	if err != nil {
		t.Fatal(err)
	}
	_, carolBallotEnv, err := carol.VoteTwoPhaseSealed("accord-equiv-v3", map[string]nex.BallotPosition{
		"opt-a": nex.BallotDissent,
		"opt-b": nex.BallotApprove,
	}, rat, 135)
	if err != nil {
		t.Fatal(err)
	}
	deliverV3ViaChunking(t, bob, alice, bobBallotEnv)
	deliverV3ViaChunking(t, carol, bob, carolBallotEnv)

	bobBundleBeforeTally, err := bob.ExportTwoPhaseBundle("accord-equiv-v3")
	if err != nil {
		t.Fatal(err)
	}
	if len(bobBundleBeforeTally.Ballots) != 2 {
		t.Fatalf("expected 2 ballots on bob before tally, got %d", len(bobBundleBeforeTally.Ballots))
	}

	// Build a standalone parallel TwoPhaseSealedAccord to simulate a malicious TallyAuthority equivocating cleanly:
	// Attack 1 (Pre-tally ballot suppression): Alice tallies ONLY Bob's ballot (omitting Carol!) -> opt-a wins instead of opt-b!
	// Wait: note Alice locally did NOT deliver carolBallotEnv to Alice above, so alice.TallyTwoPhaseAccord only sees Bob's ballot!
	_, censoredTallyEnv, err := alice.TallyTwoPhaseAccord("accord-equiv-v3", tallyKey, 150)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := bob.IncomingWithAck(censoredTallyEnv, alicePub); !errors.Is(err, nex.ErrTwoPhaseTally) {
		t.Fatalf("censored-ballot tally err = %v, want ErrTwoPhaseTally", err)
	}

	// Attack 2 (Pre-tally Freeze split-brain substitution): fresh Freeze F2 (ts=121) + tally with Carol & Bob ballots -> MUST fail with ErrTwoPhaseFreezeMismatch!
	splitAcc, err := nex.NewTwoPhaseSealedAccord(spec)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := splitAcc.ProposeOption(aliceID, opt1, 100); err != nil {
		t.Fatal(err)
	}
	if _, err := splitAcc.ProposeOption(aliceID, opt2, 110); err != nil {
		t.Fatal(err)
	}
	splitFreeze, err := splitAcc.FreezeProposals(aliceID, 121)
	if err != nil {
		t.Fatal(err)
	}
	sbBob, _ := nex.EncryptTwoPhaseSealedBallot(spec, splitFreeze, bobID, map[string]nex.BallotPosition{"opt-a": nex.BallotDissent, "opt-b": nex.BallotApprove}, rat, 130)
	sbCarol, _ := nex.EncryptTwoPhaseSealedBallot(spec, splitFreeze, carolID, map[string]nex.BallotPosition{"opt-a": nex.BallotApprove, "opt-b": nex.BallotDissent}, rat, 135)
	_ = splitAcc.CastSealedBallot(sbBob)
	_ = splitAcc.CastSealedBallot(sbCarol)
	if _, err := splitAcc.Tally(aliceID, tallyKey, 155); err != nil {
		t.Fatal(err)
	}
	splitBundle := splitAcc.Bundle()
	if err := nex.VerifyTwoPhaseSealedAccord(splitBundle); err != nil {
		t.Fatal(err)
	}
	splitCmdHash, _ := hashV3Object(nex.TwoPhaseTallySignDomain, splitBundle.Tally)
	splitRaw, _ := encode(Envelope{Kind: kindTwoPhaseTally, ProtocolID: spec.AccordID, TwoPhaseBundle: &splitBundle, Sender: alicePub, CommandHash: splitCmdHash})
	if _, _, err := bob.IncomingWithAck(splitRaw, alicePub); !errors.Is(err, nex.ErrTwoPhaseFreezeMismatch) {
		t.Fatalf("split-brain freeze tally err = %v, want ErrTwoPhaseFreezeMismatch", err)
	}

	// Deliver Carol's ballot to a fresh honest Alice tally instance so honest T1 tallies BOTH Bob + Carol (winner opt-b).
	honestAcc, err := nex.NewTwoPhaseSealedAccord(spec)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range bobBundleBeforeTally.Proposals {
		if err := honestAcc.RecordSignedProposal(p); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := honestAcc.FreezeProposals(aliceID, bobBundleBeforeTally.Freeze.FreezeTimestamp); err != nil {
		t.Fatal(err)
	}
	for _, b := range bobBundleBeforeTally.Ballots {
		// Re-encrypt/re-use same Freeze? Wait: honestAcc generated same CommitmentDigest ONLY if same TS + options -> identical Freeze!
		// Just verify honestAcc matches exact Freeze commitment:
		if honestAcc.FreezeCommitment().CommitmentDigest != b.FreezeCommitmentDigest {
			t.Fatalf("deterministic Freeze commitment mismatch")
		}
		if err := honestAcc.CastSealedBallot(b); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := honestAcc.Tally(aliceID, tallyKey, 160); err != nil {
		t.Fatal(err)
	}
	honestT1 := honestAcc.Bundle()
	t1Hash, _ := hashV3Object(nex.TwoPhaseTallySignDomain, honestT1.Tally)
	t1Raw, _ := encode(Envelope{Kind: kindTwoPhaseTally, ProtocolID: spec.AccordID, TwoPhaseBundle: &honestT1, Sender: alicePub, CommandHash: t1Hash})
	if ackRaw, _, err := bob.IncomingWithAck(t1Raw, alicePub); err != nil || len(ackRaw) == 0 {
		t.Fatalf("honest T1 IncomingWithAck err=%v ackLen=%d", err, len(ackRaw))
	}

	// Identical re-delivery of T1 MUST succeed idempotently!
	if ackRaw, _, err := bob.IncomingWithAck(t1Raw, alicePub); err != nil || len(ackRaw) == 0 {
		t.Fatalf("idempotent T1 redelivery err=%v ackLen=%d", err, len(ackRaw))
	}

	// Attack 3 (Post-tally equivocation): build T2 with same Freeze & ballots but different TalliedAt (161), passing VerifyTwoPhaseSealedAccord.
	equivAcc, _ := nex.NewTwoPhaseSealedAccord(spec)
	for _, p := range bobBundleBeforeTally.Proposals {
		_ = equivAcc.RecordSignedProposal(p)
	}
	_, _ = equivAcc.FreezeProposals(aliceID, bobBundleBeforeTally.Freeze.FreezeTimestamp)
	for _, b := range bobBundleBeforeTally.Ballots {
		_ = equivAcc.CastSealedBallot(b)
	}
	if _, err := equivAcc.Tally(aliceID, tallyKey, 161); err != nil {
		t.Fatal(err)
	}
	honestT2 := equivAcc.Bundle()
	t2Hash, _ := hashV3Object(nex.TwoPhaseTallySignDomain, honestT2.Tally)
	t2Raw, _ := encode(Envelope{Kind: kindTwoPhaseTally, ProtocolID: spec.AccordID, TwoPhaseBundle: &honestT2, Sender: alicePub, CommandHash: t2Hash})
	if _, _, err := bob.IncomingWithAck(t2Raw, alicePub); !errors.Is(err, nex.ErrTwoPhaseTally) {
		t.Fatalf("post-tally equivocating T2 err = %v, want ErrTwoPhaseTally", err)
	}

	// Confirm Bob's finalized view still holds T1 (TalliedAt == 160, winner opt-b).
	bView, err := bob.ViewTwoPhaseAccord(spec.AccordID)
	if err != nil || bView.State.Bundle.Tally.TalliedAt != 160 || bView.WinningOptionID != "opt-b" {
		t.Fatalf("bob view corrupted after equivocation attempts: %+v, err=%v", bView, err)
	}

	// Threshold branch equivocation & post-tally late partial check.
	dist, err := nex.NewThresholdKeyDistribution(3072, 2, []nex.Public{alicePub, bobPub, carolPub})
	if err != nil {
		t.Fatal(err)
	}
	defer dist.WipeShares()

	tSpec := nex.TwoPhaseSealedAccordSpec{
		AccordID:             "accord-thresh-equiv-v3",
		Nonce:                "teq-nonce-1",
		Purpose:              "Threshold anti-equivocation",
		Scope:                "release/v3",
		Participants:         []nex.Public{alicePub, bobPub, carolPub},
		AuthorizedProposers:  []string{alicePub.ID()},
		FreezeAuthority:      alicePub.ID(),
		TallyAuthority:       alicePub.ID(),
		PaillierPublicKey:    dist.PublicKey.NBytes(),
		ThresholdPublicKey:   dist.PublicKey,
		ThresholdAuthorities: dist.Authorities,
		Voters: []nex.TwoPhaseVoter{
			{Actor: bobPub.ID(), Weight: 1},
			{Actor: carolPub.ID(), Weight: 1},
		},
		MinProposals: 2,
		MaxOptions:   2,
		BallotMode:   nex.BallotSingleChoice,
	}

	// Prepare two parallel threshold accords with same freeze/ballots to produce conflicting T1 ({a,b}) and T2 ({a,c}).
	mkThreshAccord := func() (*nex.TwoPhaseSealedAccord, nex.TwoPhaseThresholdSnapshot) {
		acc, _ := nex.NewTwoPhaseSealedAccord(tSpec)
		_, _ = acc.ProposeOption(aliceID, opt1, 100)
		_, _ = acc.ProposeOption(aliceID, opt2, 110)
		fr, _ := acc.FreezeProposals(aliceID, 120)
		bb, _ := nex.EncryptTwoPhaseSealedBallot(tSpec, fr, bobID, map[string]nex.BallotPosition{"opt-a": nex.BallotApprove}, rat, 130)
		bc, _ := nex.EncryptTwoPhaseSealedBallot(tSpec, fr, carolID, map[string]nex.BallotPosition{"opt-a": nex.BallotApprove}, rat, 135)
		_ = acc.CastSealedBallot(bb)
		_ = acc.CastSealedBallot(bc)
		sn, _ := nex.PrepareTwoPhaseThresholdSnapshot(acc, dist.PublicKey)
		return acc, sn
	}

	accT1, snapT1 := mkThreshAccord()
	// Copy exact ballots/freeze into accT2 so Freeze & Snapshot match, only differing in partial subset {alice,carol}!
	b1 := accT1.Bundle()
	accT2, _ := nex.NewTwoPhaseSealedAccord(tSpec)
	for _, p := range b1.Proposals {
		_ = accT2.RecordSignedProposal(p)
	}
	_, _ = accT2.FreezeProposals(aliceID, b1.Freeze.FreezeTimestamp)
	for _, b := range b1.Ballots {
		_ = accT2.CastSealedBallot(b)
	}

	shAlice, _ := dist.TakeShare(alicePub.ID())
	defer shAlice.Wipe()
	shBob, _ := dist.TakeShare(bobPub.ID())
	defer shBob.Wipe()
	shCarol, _ := dist.TakeShare(carolPub.ID())
	defer shCarol.Wipe()

	pA, _ := nex.ComputeTwoPhaseThresholdPartial(dist.PublicKey, dist.Authorities, snapT1, aliceID, shAlice, 150)
	pB, _ := nex.ComputeTwoPhaseThresholdPartial(dist.PublicKey, dist.Authorities, snapT1, bobID, shBob, 155)
	pC, _ := nex.ComputeTwoPhaseThresholdPartial(dist.PublicKey, dist.Authorities, snapT1, carolID, shCarol, 160)

	tb1, err := nex.FinalizeTwoPhaseThresholdTally(accT1, dist.PublicKey, dist.Authorities, []nex.TwoPhaseThresholdPartialDecryption{pA, pB}, 0)
	if err != nil {
		t.Fatal(err)
	}
	tb2, err := nex.FinalizeTwoPhaseThresholdTally(accT2, dist.PublicKey, dist.Authorities, []nex.TwoPhaseThresholdPartialDecryption{pA, pC}, 0)
	if err != nil {
		t.Fatal(err)
	}

	tb1Raw, _ := encode(Envelope{Kind: kindTwoPhaseTally, ProtocolID: tSpec.AccordID, TwoPhaseThresholdBundle: &tb1, Sender: alicePub, CommandHash: tb1.ThresholdTally.TallyDigest})
	tb2Raw, _ := encode(Envelope{Kind: kindTwoPhaseTally, ProtocolID: tSpec.AccordID, TwoPhaseThresholdBundle: &tb2, Sender: alicePub, CommandHash: tb2.ThresholdTally.TallyDigest})

	// Pre-tally threshold anti-censorship: seed bob with tSpec + open + proposals + freeze + both ballots, then reject a censored threshold tally omitting carol's ballot!
	tOpenRaw, _ := encode(Envelope{Kind: kindTwoPhaseOpen, ProtocolID: tSpec.AccordID, TwoPhaseSpec: &tSpec, Sender: alicePub, CommandHash: b1.Proposals[0].SpecDigest})
	if _, _, err := bob.IncomingWithAck(tOpenRaw, alicePub); err != nil {
		t.Fatalf("bob threshold open: %v", err)
	}
	for _, prop := range b1.Proposals {
		ph, _ := hashV3Object(nex.TwoPhaseProposalSignDomain, prop)
		pr, _ := encode(Envelope{Kind: kindTwoPhasePropose, ProtocolID: tSpec.AccordID, TwoPhaseProposal: &prop, Sender: alicePub, CommandHash: ph})
		if _, _, err := bob.IncomingWithAck(pr, alicePub); err != nil {
			t.Fatalf("bob threshold propose: %v", err)
		}
	}
	frRaw, _ := encode(Envelope{Kind: kindTwoPhaseFreeze, ProtocolID: tSpec.AccordID, TwoPhaseFreeze: b1.Freeze, Sender: alicePub, CommandHash: b1.Freeze.CommitmentDigest})
	if _, _, err := bob.IncomingWithAck(frRaw, alicePub); err != nil {
		t.Fatalf("bob threshold freeze: %v", err)
	}
	for _, bal := range b1.Ballots {
		bh, _ := hashV3Object(nex.TwoPhaseBallotSignDomain, bal)
		fromPub := bobPub
		if bal.VoterID == carolPub.ID() {
			fromPub = carolPub
		}
		br, _ := encode(Envelope{Kind: kindTwoPhaseBallot, ProtocolID: tSpec.AccordID, TwoPhaseBallot: &bal, Sender: fromPub, CommandHash: bh})
		if _, _, err := bob.IncomingWithAck(br, fromPub); err != nil {
			t.Fatalf("bob threshold ballot: %v", err)
		}
	}
	censAcc, _ := nex.NewTwoPhaseSealedAccord(tSpec)
	for _, p := range b1.Proposals {
		_ = censAcc.RecordSignedProposal(p)
	}
	_, _ = censAcc.FreezeProposals(aliceID, b1.Freeze.FreezeTimestamp)
	_ = censAcc.CastSealedBallot(b1.Ballots[0]) // omits b1.Ballots[1]
	censSnap, _ := nex.PrepareTwoPhaseThresholdSnapshot(censAcc, dist.PublicKey)
	cpA, _ := nex.ComputeTwoPhaseThresholdPartial(dist.PublicKey, dist.Authorities, censSnap, aliceID, shAlice, 150)
	cpB, _ := nex.ComputeTwoPhaseThresholdPartial(dist.PublicKey, dist.Authorities, censSnap, bobID, shBob, 155)
	censTB, err := nex.FinalizeTwoPhaseThresholdTally(censAcc, dist.PublicKey, dist.Authorities, []nex.TwoPhaseThresholdPartialDecryption{cpA, cpB}, 0)
	if err != nil {
		t.Fatal(err)
	}
	censRaw, _ := encode(Envelope{Kind: kindTwoPhaseTally, ProtocolID: tSpec.AccordID, TwoPhaseThresholdBundle: &censTB, Sender: alicePub, CommandHash: censTB.ThresholdTally.TallyDigest})
	if _, _, err := bob.IncomingWithAck(censRaw, alicePub); !errors.Is(err, nex.ErrTwoPhaseTally) {
		t.Fatalf("censored threshold tally err = %v, want ErrTwoPhaseTally", err)
	}

	// Deliver honest tb1 to bob -> accepted!
	if ackRaw, _, err := bob.IncomingWithAck(tb1Raw, alicePub); err != nil || len(ackRaw) == 0 {
		t.Fatalf("honest tb1 IncomingWithAck err=%v ackLen=%d", err, len(ackRaw))
	}
	// Identical re-delivery of tb1 -> idempotent!
	if _, _, err := bob.IncomingWithAck(tb1Raw, alicePub); err != nil {
		t.Fatalf("idempotent threshold tb1 redelivery: %v", err)
	}
	// Equivocating threshold bundle tb2 -> MUST fail closed (ErrTwoPhaseTally)!
	if _, _, err := bob.IncomingWithAck(tb2Raw, alicePub); !errors.Is(err, nex.ErrTwoPhaseTally) {
		t.Fatalf("equivocating threshold tb2 err = %v, want ErrTwoPhaseTally", err)
	}
	// Late partial pC from Carol AFTER tb1 already finalized -> MUST fail closed (ErrTwoPhasePhase)!
	if _, _, err := bob.SubmitTwoPhaseThresholdPartial(tSpec.AccordID, snapT1, pC); !errors.Is(err, nex.ErrTwoPhasePhase) {
		t.Fatalf("late partial post-tally err = %v, want ErrTwoPhasePhase", err)
	}
	// Re-submitting already-included pA idempotently -> OK!
	if _, _, err := bob.SubmitTwoPhaseThresholdPartial(tSpec.AccordID, snapT1, pA); err != nil {
		t.Fatalf("idempotent post-tally partial retry err = %v", err)
	}
}
