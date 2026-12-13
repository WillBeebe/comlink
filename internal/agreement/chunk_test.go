package agreement

import (
	"bytes"
	"path/filepath"
	"testing"

	"github.com/WillBeebe/nexum/v3/circuit"
	"github.com/WillBeebe/nexum/v3/nex"
)

func TestChunkSplitAndReassembleAndTamper(t *testing.T) {
	// Small payload (<= SinglePacketMaxBytes) stays single-packet (zero chunk overhead).
	small := bytes.Repeat([]byte("a"), 1024)
	frames, err := SplitForWire(small)
	if err != nil {
		t.Fatalf("SplitForWire(small): %v", err)
	}
	if len(frames) != 1 || IsChunk(frames[0]) || !bytes.Equal(frames[0], small) {
		t.Fatalf("expected 1 unchunked frame, got %d", len(frames))
	}

	// Oversized payload (220 KiB, e.g. large AccordBundle/TaskHandoff) splits cleanly under circuit.MaxText.
	big := make([]byte, 220*1024)
	for i := range big {
		big[i] = byte((i*31 + 7) & 0xff)
	}
	frames, err = SplitForWire(big)
	if err != nil {
		t.Fatalf("SplitForWire(220KiB): %v", err)
	}
	if len(frames) < 5 {
		t.Fatalf("expected >=5 chunks for 220KiB, got %d", len(frames))
	}
	for i, f := range frames {
		if !IsChunk(f) || len(f) > circuit.MaxText {
			t.Fatalf("chunk %d invalid or exceeds MaxText (%d > %d)", i, len(f), circuit.MaxText)
		}
	}

	// Feed out-of-order + duplicate chunk; reassembly must match byte-for-byte.
	asm := NewChunkAssembler()
	for i := len(frames) - 1; i >= 1; i-- {
		got, done, err := asm.Feed(frames[i])
		if err != nil || done || got != nil {
			t.Fatalf("intermediate chunk %d got done=%v err=%v", i, done, err)
		}
	}
	// Duplicate chunk is idempotent.
	if _, done, err := asm.Feed(frames[1]); err != nil || done {
		t.Fatalf("duplicate chunk failed: done=%v err=%v", done, err)
	}
	got, done, err := asm.Feed(frames[0])
	if err != nil || !done || !bytes.Equal(got, big) {
		t.Fatalf("final reassembly failed: done=%v len=%d err=%v", done, len(got), err)
	}

	// Tampering with one byte inside a chunk must fail SHA-256 verification on final frame.
	tampered := bytes.Clone(frames[0])
	idx := bytes.Index(tampered, []byte(`"data":"`))
	if idx < 0 {
		t.Fatal("missing data field in chunk")
	}
	pos := idx + len(`"data":"`) + 4
	if tampered[pos] == 'A' {
		tampered[pos] = 'B'
	} else {
		tampered[pos] = 'A'
	}
	asm2 := NewChunkAssembler()
	for i := 1; i < len(frames); i++ {
		if _, _, err := asm2.Feed(frames[i]); err != nil {
			t.Fatalf("feed %d: %v", i, err)
		}
	}
	if _, done, err := asm2.Feed(tampered); err == nil || done {
		t.Fatalf("tampered chunk unexpectedly succeeded: done=%v err=%v", done, err)
	}

	// Clear wipes partial state.
	asm3 := NewChunkAssembler()
	if _, _, err := asm3.Feed(frames[0]); err != nil {
		t.Fatal(err)
	}
	asm3.Clear()
	if len(asm3.transfers) != 0 || asm3.totalBytes != 0 {
		t.Fatalf("Clear did not release partial transfers")
	}

	// Payload > 2 MiB fails closed.
	huge := make([]byte, MaxChunkedAgreementBytes+1)
	if _, err := SplitForWire(huge); err == nil {
		t.Fatal("expected >2MiB envelope to fail")
	}
}

func TestMultiWitnessBlockFastAccordAndHandoffSession(t *testing.T) {
	dir := t.TempDir()
	coordID, _ := nex.NewIdentity()
	workerID, _ := nex.NewIdentity()
	wit1ID, _ := nex.NewIdentity()
	wit2ID, _ := nex.NewIdentity()
	cPub, _ := coordID.Public()
	wPub, _ := workerID.Public()
	w1Pub, _ := wit1ID.Public()
	w2Pub, _ := wit2ID.Public()

	h := uint64(2)
	sCoord, err := Open(filepath.Join(dir, "coord.json"), coordID, "coord")
	if err != nil {
		t.Fatal(err)
	}
	sCoord.SetHeight(func() uint64 { return h })
	sWorker, err := Open(filepath.Join(dir, "worker.json"), workerID, "worker")
	if err != nil {
		t.Fatal(err)
	}
	sWorker.SetHeight(func() uint64 { return h })
	sWit1, err := Open(filepath.Join(dir, "wit1.json"), wit1ID, "wit1")
	if err != nil {
		t.Fatal(err)
	}
	sWit1.SetHeight(func() uint64 { return h })

	// 1. Multi-witness (2 witnesses) + block_fast protocol open & propagation.
	terms := &Terms{
		Version:          nex.ProtocolVersionV2,
		DissentPolicy:    "block_fast",
		WorkByHeight:     20,
		ReturnByHeight:   40,
		SuccessArtifacts: []string{"out"},
		FailureArtifacts: []string{"partial"},
	}
	resp, openRaw, err := sCoord.OpenMultiWitnessTerms(wPub, []nex.Public{w1Pub, w2Pub}, "dual witness task", "verified artifact", "swarm/mw", "mw-1", terms)
	if err != nil {
		t.Fatalf("OpenMultiWitnessTerms: %v", err)
	}
	if _, _, err := sWorker.IncomingWithAck(openRaw, cPub); err != nil {
		t.Fatalf("worker incoming open: %v", err)
	}
	if _, _, err := sWit1.IncomingWithAck(openRaw, cPub); err != nil {
		t.Fatalf("wit1 incoming open: %v", err)
	}
	bundle, err := sCoord.ExportBundle(resp.AgreementID)
	if err != nil {
		t.Fatal(err)
	}
	if len(bundle.Spec.RequiredWitnesses) != 2 || bundle.Spec.DissentPolicy != "block_fast" {
		t.Fatalf("unexpected multi-witness spec: %+v", bundle.Spec)
	}

	// 2. Accord open + apply + convergence over v2 envelopes.
	accSpec := nex.AccordSpec{
		Version:      nex.AccordVersion,
		Nonce:        "acc-comlink-1",
		Purpose:      "federated accord decision",
		Scope:        "swarm/arch",
		PolicyHash:   nex.Hash("policy"),
		Participants: []nex.Public{cPub, wPub, w1Pub},
		Roles: []nex.AccordRoleGrant{
			{ID: "r-c", Actor: cPub.ID(), Scope: "swarm/arch", Permissions: []nex.AccordPermission{nex.AccordPermitVote, nex.AccordPermitResolve}, Weight: 1, ExpiresAtHeight: 40, LimitsHash: nex.Hash("l")},
			{ID: "r-w", Actor: wPub.ID(), Scope: "swarm/arch", Permissions: []nex.AccordPermission{nex.AccordPermitVote}, Weight: 1, ExpiresAtHeight: 40, LimitsHash: nex.Hash("l")},
			{ID: "r-v", Actor: w1Pub.ID(), Scope: "swarm/arch", Permissions: []nex.AccordPermission{nex.AccordPermitVote}, Weight: 1, ExpiresAtHeight: 40, LimitsHash: nex.Hash("l")},
		},
		Options: []nex.AccordOption{
			{
				ID: "opt-a", Title: "option A", Priority: 1,
				Binding: nex.OptionBinding{Kind: nex.BindingDisposition, Disposition: "continue", ActionHash: nex.Hash("act-a"), ParametersHash: nex.Hash("par-a")},
			},
			{
				ID: "opt-b", Title: "option B", Priority: 2,
				Binding: nex.OptionBinding{Kind: nex.BindingDisposition, Disposition: "hold", ActionHash: nex.Hash("act-b"), ParametersHash: nex.Hash("par-b")},
			},
		},
		VoteByHeight:    30,
		ResolveByHeight: 40,
		Rules: nex.DecisionRules{
			BallotMode:             nex.BallotSingleChoice,
			BallotPrivacy:          nex.BallotPrivacyPublic,
			MinParticipationCount:  2,
			MinParticipationWeight: 2,
			MinApprovalCount:       2,
			MinApprovalWeight:      2,
			Veto:                   nex.VetoPolicy{Mode: nex.VetoDisabled},
			TieBreak:               nex.TieBreakDeadlock,
		},
		MaxEvents: 64,
	}
	vCoord, accOpenRaw, err := sCoord.OpenAccord(accSpec)
	if err != nil {
		t.Fatalf("OpenAccord: %v", err)
	}
	ackOpen, isAck, err := sWorker.IncomingWithAck(accOpenRaw, cPub)
	if err != nil || isAck || len(ackOpen) == 0 {
		t.Fatalf("worker incoming accord_open: isAck=%v err=%v", isAck, err)
	}
	if _, isAck2, err := sCoord.IncomingWithAck(ackOpen, wPub); err != nil || !isAck2 {
		t.Fatalf("coord incoming accord ack: isAck=%v err=%v", isAck2, err)
	}
	_, conv, err := sCoord.ViewAccord(vCoord.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !conv[wPub.ID()].Converged {
		t.Fatalf("expected worker converged on Accord, got %+v", conv)
	}

	// 3. Verified TaskHandoff over comlink-agreement-v2 envelope.
	key := bytes.Repeat([]byte{41}, 32)
	goals, err := nex.OpenGoalStore(filepath.Join(dir, "goals"), key)
	if err != nil {
		t.Fatal(err)
	}
	attempts, err := nex.OpenProtocolStore(filepath.Join(dir, "attempts"), key)
	if err != nil {
		t.Fatal(err)
	}
	cStore, err := nex.OpenCoordinationStore(filepath.Join(dir, "coord-store"), key, goals, attempts)
	if err != nil {
		t.Fatal(err)
	}
	goal := nex.GoalSpec{
		Nonce: "g-handoff", Purpose: "handoff test", ConstraintsHash: nex.Hash("c"),
		CompletionPolicyHash: nex.Hash("p"), Planners: []nex.Public{cPub},
	}
	goalID, err := goals.Create(goal)
	if err != nil {
		t.Fatal(err)
	}
	tSpec := nex.TaskSpec{
		GoalID: goalID, Nonce: "t-handoff", Purpose: "produce artifact", Scope: "swarm/h",
		SpecificationHash: nex.Hash("s"), AcceptanceHash: nex.Hash("a"), FailurePolicyHash: nex.Hash("f"),
		Authority: cPub, Outputs: []string{"out"}, FailureOutputs: []string{"fail"},
	}
	plan := nex.PlanRevision{GoalID: goalID, Head: goalID, Planner: cPub.ID(), RequestID: "plan-1", Tasks: []nex.TaskSpec{tSpec}}
	if _, err := goals.Apply(plan, nex.Sign(coordID, nex.PlanSignatureDomain, plan)); err != nil {
		t.Fatal(err)
	}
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
		TaskID: tSpec.ID(), Generation: 1,
		Return: nex.ReturnRequirements{SuccessArtifacts: []string{"out"}, FailureArtifacts: []string{"fail"}, AllowedDisposition: []string{"continue", "retry", "refuse"}},
	}
	p, err := nex.NewProtocol(tProtSpec)
	if err != nil {
		t.Fatal(err)
	}
	claim := nex.ClaimRequest{GoalID: goalID, TaskID: tSpec.ID(), WorkerID: wPub.ID(), RequestID: "cl-1", ProtocolID: p.View().ID, LeaseUntilHeight: 41}
	claimSig := nex.Sign(coordID, nex.ClaimSignatureDomain, claim)
	lease, err := cStore.Claim(claim, claimSig, tProtSpec, 2)
	if err != nil {
		t.Fatal(err)
	}
	seq := 0
	applyProt := func(signer nex.Identity, grant, action string, mut func(*nex.ProtocolCommand)) {
		t.Helper()
		seq++
		pub, _ := signer.Public()
		cmd := p.Prepare(pub.ID(), grant, tProtSpec.Scope, action, "req-"+string(rune('a'+seq)), uint64(2+seq))
		if action == "admit" {
			cmd.GrantID = ""
			cmd.Scope = ""
		}
		if mut != nil {
			mut(&cmd)
		}
		sig := nex.Sign(signer, "protocol", cmd)
		if _, err := p.Apply(cmd, sig, cmd.Height); err != nil {
			t.Fatalf("protocol apply %s: %v", action, err)
		}
		if _, err := attempts.Apply(claim.ProtocolID, cmd, sig, cmd.Height); err != nil {
			t.Fatalf("attempts apply %s: %v", action, err)
		}
	}
	for _, a := range []nex.Identity{coordID, workerID, wit1ID} {
		applyProt(a, "", "admit", nil)
	}
	applyProt(coordID, "owner", "commit", nil)
	artRef := nex.ArtifactRef{MediaType: "text/plain", Size: 3, Digest: nex.Hash("out-val")}
	applyProt(workerID, "worker", "report", func(c *nex.ProtocolCommand) {
		c.Report = &nex.WorkReport{
			Outcome: nex.WorkCompleted, Stage: "work", ReasonHash: nex.Hash("ok"), Evidence: []string{artRef.Digest},
			Manifest: &nex.EvidenceManifest{MethodHash: nex.Hash("m"), Outputs: []nex.NamedArtifact{{Name: "out", Ref: artRef}}},
		}
	})
	applyProt(wit1ID, "witness", "review", func(c *nex.ProtocolCommand) {
		c.Review = &nex.WitnessReview{ReportHash: nex.Hash(p.View().Report), AssessmentHash: nex.Hash("verified")}
	})
	applyProt(coordID, "owner", "resolve", func(c *nex.ProtocolCommand) {
		c.Resolution = &nex.Resolution{ReportHash: nex.Hash(p.View().Report), Outcome: "accept", ReasonHash: nex.Hash("done")}
	})
	applyProt(workerID, "worker", "return", func(c *nex.ProtocolCommand) {
		v := p.View()
		c.Return = &nex.ReturnManifest{
			ResolutionHash: nex.Hash(v.Resolution), ReviewsHash: nex.Hash(v.Reviews),
			Evidence: append([]string(nil), v.Report.Evidence...), Uncertainty: "none",
			SafeAssumptions: []string{"checked"}, Disposition: "continue",
			Artifacts: []nex.ReturnArtifact{{ID: "out", Commitment: artRef.Digest, ReuseRestrictions: "verified"}},
		}
	})
	pv := p.View()
	if _, err := cStore.Finalize(lease, pv.Head, pv.Height); err != nil {
		t.Fatal(err)
	}
	handoff, err := cStore.ExportHandoff(claim, claimSig)
	if err != nil {
		t.Fatal(err)
	}
	wantHash := nex.Hash(handoff.Result)
	res, hRaw, err := sCoord.PrepareHandoff(handoff, tSpec.ID(), wantHash)
	if err != nil {
		t.Fatalf("PrepareHandoff: %v", err)
	}
	if res.Outcome != nex.TaskAccepted {
		t.Fatalf("unexpected handoff outcome: %+v", res)
	}
	hAck, isAckH, err := sWorker.IncomingWithAck(hRaw, cPub)
	if err != nil || isAckH || len(hAck) == 0 {
		t.Fatalf("worker incoming handoff: isAck=%v err=%v", isAckH, err)
	}
	gotH, err := sWorker.GetHandoff(tSpec.ID())
	if err != nil || nex.Hash(gotH.Result) != wantHash {
		t.Fatalf("worker GetHandoff mismatch: err=%v", err)
	}
}
