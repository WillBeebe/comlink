package agreement

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/WillBeebe/nexum/v3/nex"
)

// A peer's freeze is persisted without touching the cached pre-freeze live
// accord. Reusing that cache used to accept post-freeze proposals and then
// overwrite the stored bundle with an unfrozen copy, erasing the freeze.
func TestV3RemoteFreezeDropsStaleLiveAccord(t *testing.T) {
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
	if _, err := Open(filepath.Join(dir, "carol"), carolID, "acme"); err != nil {
		t.Fatal(err)
	}

	proof := frozenPeerEvidence(t, aliceID, alicePub, bobPub, carolPub)
	tallyKey := getTestSealedTallyKey(t)
	spec := nex.TwoPhaseSealedAccordSpec{
		AccordID:            "accord-stale-1",
		Nonce:               "stale-nonce-1",
		Purpose:             "stale live accord regression",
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
		Evidence: []nex.EvidenceSlot{{
			ID: "ci", Kind: nex.EvidenceProtocolBundle, ProtocolID: nex.Hash(proof.Spec),
			ExpectedAuthority: alicePub.ID(), ExpectedHead: proof.Events[len(proof.Events)-1].ReceiptHash,
			RequiredAttester: bobPub.ID(),
		}},
		MinProposals: 2,
		MaxOptions:   4,
		BallotMode:   nex.BallotSingleChoice,
		TieBreak:     nex.TieBreakLexicographicID,
	}
	_, openEnv, err := alice.OpenTwoPhaseAccord(spec)
	if err != nil {
		t.Fatal(err)
	}
	deliverV3ViaChunking(t, alice, bob, openEnv)

	_, p1, err := alice.ProposeTwoPhaseOption(spec.AccordID, makeV3Option("opt-a", "A", 1), 100)
	if err != nil {
		t.Fatal(err)
	}
	deliverV3ViaChunking(t, alice, bob, p1)
	_, p2, err := bob.ProposeTwoPhaseOption(spec.AccordID, makeV3Option("opt-b", "B", 2), 110)
	if err != nil {
		t.Fatal(err)
	}
	deliverV3ViaChunking(t, bob, alice, p2)

	// Bob has a cached open accord when the remote freeze arrives.
	stale := bob.twoPhaseLive[spec.AccordID]
	if stale == nil {
		t.Fatal("expected a cached open accord")
	}
	_, freezeEnv, err := alice.FreezeTwoPhaseProposals(spec.AccordID, 120)
	if err != nil {
		t.Fatal(err)
	}
	deliverV3ViaChunking(t, alice, bob, freezeEnv)

	if bob.twoPhaseLive[spec.AccordID] != nil {
		t.Fatal("remote freeze left an open accord cached")
	}
	// Simulate a second session reading the freeze with an older cache.
	bob.twoPhaseLive[spec.AccordID] = stale
	before, err := bob.ViewTwoPhaseAccord(spec.AccordID)
	if err != nil {
		t.Fatal(err)
	}
	if before.Phase != nex.TwoPhaseSealedVoting || before.FreezeCommitment == "" {
		t.Fatalf("bob view after freeze = %+v", before)
	}

	if _, _, err := bob.ProposeTwoPhaseOption(spec.AccordID, makeV3Option("opt-late", "Late", 3), 125); !errors.Is(err, nex.ErrTwoPhasePhase) {
		t.Fatalf("post-freeze propose on peer err = %v, want ErrTwoPhasePhase", err)
	}

	after, err := bob.ViewTwoPhaseAccord(spec.AccordID)
	if err != nil {
		t.Fatal(err)
	}
	if after.Phase != nex.TwoPhaseSealedVoting || after.FreezeCommitment != before.FreezeCommitment {
		t.Fatalf("freeze was erased on peer: before=%+v after=%+v", before, after)
	}

	delete(bob.twoPhaseLive, spec.AccordID)
	_, _, err = bob.VoteTwoPhaseSealed(spec.AccordID, map[string]nex.BallotPosition{
		"opt-a": nex.BallotDissent, "opt-b": nex.BallotApprove,
	}, nex.Hash("rationale"), 130)
	if err != nil {
		t.Fatal(err)
	}
	payload := nex.AttestPayload{EvidenceID: "ci", Protocol: &proof}
	_, raw, err := bob.AttestTwoPhaseEvidence(spec.AccordID, payload, 140)
	if err != nil {
		t.Fatalf("attestation after a peer freeze: %v", err)
	}
	deliverV3ViaChunking(t, bob, alice, raw)
	if _, _, err := bob.AttestTwoPhaseEvidence(spec.AccordID, payload, 141); !errors.Is(err, nex.ErrTwoPhasePhase) {
		t.Fatalf("duplicate attestation: %v", err)
	}
	bundle, err := bob.ExportTwoPhaseBundle(spec.AccordID)
	if err != nil {
		t.Fatal(err)
	}
	if bundle.Freeze == nil || bundle.Freeze.CommitmentDigest != before.FreezeCommitment ||
		len(bundle.Ballots) != 1 || len(bundle.Attests) != 1 || len(bundle.Proposals) != 2 || bob.twoPhaseLive[spec.AccordID] != nil {
		t.Fatal("attestation changed frozen state or reopened the cache")
	}
}

// Use a terminal protocol with a signed deadline closeout as the evidence.
func frozenPeerEvidence(t *testing.T, owner nex.Identity, cPub, wPub, w1Pub nex.Public) nex.ProtocolBundle {
	t.Helper()
	tProtSpec := nex.ProtocolSpec{
		Version: nex.ProtocolVersionV2, Nonce: "tp-1", Purpose: "produce artifact", IntendedOutcome: "out",
		Scope: "swarm/h", SpecificationHash: nex.Hash("s"), AcceptanceHash: nex.Hash("a"), FailurePolicyHash: nex.Hash("f"),
		Initiator: cPub.ID(), Participants: []nex.Public{cPub, wPub, w1Pub},
		Roles: []nex.RoleGrant{
			{ID: "owner", Actor: cPub.ID(), Label: "owner", Scope: "swarm/h", Permissions: []nex.ProtocolPermission{nex.PermitCommit, nex.PermitDecide, nex.PermitReturn}, ExpiresAtHeight: 40, LimitsHash: nex.Hash("l"), EvidenceObligation: nex.Hash("e")},
			{ID: "worker", Actor: wPub.ID(), Label: "worker", Scope: "swarm/h", Permissions: []nex.ProtocolPermission{nex.PermitWork, nex.PermitReturn}, ExpiresAtHeight: 40, LimitsHash: nex.Hash("l"), EvidenceObligation: nex.Hash("e")},
			{ID: "witness", Actor: w1Pub.ID(), Label: "witness", Scope: "swarm/h", Permissions: []nex.ProtocolPermission{nex.PermitReview}, ExpiresAtHeight: 40, LimitsHash: nex.Hash("l"), EvidenceObligation: nex.Hash("e")},
		},
		WorkByHeight: 20, ReturnByHeight: 40, RequiredWitnesses: []string{w1Pub.ID()}, DissentPolicy: "block_fast", MaxEvents: 16,
		TaskID: nex.Hash("evidence-task"), Generation: 1,
		Return: nex.ReturnRequirements{SuccessArtifacts: []string{"out"}, FailureArtifacts: []string{"fail"}, AllowedDisposition: []string{"continue", "retry", "refuse"}},
	}
	p, err := nex.NewProtocol(tProtSpec)
	if err != nil {
		t.Fatal(err)
	}

	admit := p.Prepare(cPub.ID(), "", "", "admit", "admit-1", 1)
	if _, err := p.Apply(admit, nex.Sign(owner, "protocol", admit), admit.Height); err != nil {
		t.Fatal(err)
	}
	cmd := p.Prepare(cPub.ID(), "owner", tProtSpec.Scope, "incomplete", "close-1", tProtSpec.ReturnByHeight)
	cmd.Incomplete = &nex.IncompleteReturn{
		ReasonHash: nex.Hash("deadline"),
		Artifacts:  []nex.NamedArtifact{{Name: "fail", Ref: nex.ArtifactRef{MediaType: "text/plain", Size: 3, Digest: nex.Hash("log")}}},
	}
	if _, err := p.Apply(cmd, nex.Sign(owner, "protocol", cmd), cmd.Height); err != nil {
		t.Fatal(err)
	}
	return p.Bundle()
}
