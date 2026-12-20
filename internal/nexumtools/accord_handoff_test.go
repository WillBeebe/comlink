package nexumtools_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"testing"

	"github.com/WillBeebe/nexum/v3/nex"
	"github.com/WillBeebe/nexum/v3/session"
)

func TestMultiWitnessAccordAndHandoffSession(t *testing.T) {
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
	sCoord, err := session.Open(filepath.Join(dir, "coord.json"), coordID, "coord")
	if err != nil {
		t.Fatal(err)
	}
	sCoord.SetHeight(func() uint64 { return h })
	sWorker, err := session.Open(filepath.Join(dir, "worker.json"), workerID, "worker")
	if err != nil {
		t.Fatal(err)
	}
	sWorker.SetHeight(func() uint64 { return h })
	sWit1, err := session.Open(filepath.Join(dir, "wit1.json"), wit1ID, "wit1")
	if err != nil {
		t.Fatal(err)
	}
	sWit1.SetHeight(func() uint64 { return h })
	sWit2, err := session.Open(filepath.Join(dir, "wit2.json"), wit2ID, "wit2")
	if err != nil {
		t.Fatal(err)
	}
	sWit2.SetHeight(func() uint64 { return h })

	// 1. Multi-witness (2 witnesses) V3 protocol open, report, 2 reviews, finalize & export over v3 envelopes.
	blockCrit := true
	terms := &session.Terms{
		StageID:            "execute",
		RequiredWitnessesM: 2,
		RequiredFamilies:   1,
		BlockOnCritical:    &blockCrit,
		SuccessArtifacts:   []string{"out"},
		FailureArtifacts:   []string{"partial"},
	}
	resp, openRaw, err := sCoord.OpenMultiWitnessTerms(wPub, []nex.Public{w1Pub, w2Pub}, "dual witness task", "mw-1", terms)
	if err != nil {
		t.Fatalf("OpenMultiWitnessTerms: %v", err)
	}
	if _, _, err := sWorker.IncomingWithAck(openRaw, cPub); err != nil {
		t.Fatalf("worker incoming open: %v", err)
	}
	if _, _, err := sWit1.IncomingWithAck(openRaw, cPub); err != nil {
		t.Fatalf("wit1 incoming open: %v", err)
	}
	if _, _, err := sWit2.IncomingWithAck(openRaw, cPub); err != nil {
		t.Fatalf("wit2 incoming open: %v", err)
	}

	artPayload := []byte("verified-out")
	artDigestSum := sha256.Sum256(artPayload)
	artRef := nex.ArtifactRef{MediaType: "text/plain", Size: uint64(len(artPayload)), Digest: hex.EncodeToString(artDigestSum[:])}
	_, repEnv, _, err := sWorker.Apply(session.ApplyInput{
		ProtocolID: resp.AgreementID, Request: "mw-rep", Action: "report", Destination: "coord",
		Stage: "execute", Summary: "dual witness deliverable", Artifacts: []nex.NamedArtifact{{Name: "out", Ref: artRef}},
	})
	if err != nil {
		t.Fatalf("worker report: %v", err)
	}
	for _, recv := range []*session.Session{sCoord, sWit1, sWit2} {
		if _, _, err := recv.IncomingWithAck(repEnv, wPub); err != nil {
			t.Fatalf("deliver report: %v", err)
		}
	}
	_, revEnv1, _, err := sWit1.Apply(session.ApplyInput{
		ProtocolID: resp.AgreementID, Request: "mw-rev-1", Action: "review", Destination: "coord",
		Stage: "execute", ModelFamily: "gemini", Severity: nex.SeverityAdvisory, Score: 0.95, Assessment: "verified dual witness output",
	})
	if err != nil {
		t.Fatalf("witness 1 review: %v", err)
	}
	for _, recv := range []*session.Session{sCoord, sWit2} {
		if _, _, err := recv.IncomingWithAck(revEnv1, w1Pub); err != nil {
			t.Fatalf("deliver witness 1 review: %v", err)
		}
	}
	_, revEnv2, _, err := sWit2.Apply(session.ApplyInput{
		ProtocolID: resp.AgreementID, Request: "mw-rev-2", Action: "review", Destination: "coord",
		Stage: "execute", ModelFamily: "anthropic", Severity: nex.SeverityAdvisory, Score: 0.95, Assessment: "verified dual witness output",
	})
	if err != nil {
		t.Fatalf("witness 2 review: %v", err)
	}
	for _, recv := range []*session.Session{sCoord, sWit1, sWorker} {
		if _, _, err := recv.IncomingWithAck(revEnv2, w2Pub); err != nil {
			t.Fatalf("deliver witness 2 review: %v", err)
		}
	}
	h = 6
	_, finEnv, _, err := sCoord.Apply(session.ApplyInput{
		ProtocolID: resp.AgreementID, Request: "mw-fin", Action: "finalize", Destination: "worker",
		Stage: "execute", Outcome: nex.TaskAccepted, Reason: "quorum satisfied",
		Artifacts: []nex.NamedArtifact{{Name: "out", Ref: artRef}},
	})
	if err != nil {
		t.Fatalf("coord finalize: %v", err)
	}
	if _, _, err := sWorker.IncomingWithAck(finEnv, cPub); err != nil {
		t.Fatalf("worker receive finalize: %v", err)
	}
	bundle, err := sCoord.ExportBundle(resp.AgreementID)
	if err != nil {
		t.Fatal(err)
	}
	if len(bundle.Spec.Stages) != 1 || len(bundle.Spec.Stages[0].AllowedWitnesses) != 2 || !bundle.Spec.ReviewPolicy.BlockOnCritical {
		t.Fatalf("unexpected multi-witness V3 spec: %+v", bundle.Spec)
	}

	// 2. Native V3 PublicAccordV3 open + ballot + resolve + convergence over comlink-agreement-v3 envelopes.
	accordID := nex.Hash("acc-comlink-v3-1")
	accSpec := nex.PublicAccordV3Spec{
		WireGeneration:     nex.WireGenerationV3,
		WireSchema:         nex.WireSchemaV3,
		WireKind:           nex.WireKindAccordPublicV3,
		AccordID:           accordID,
		Nonce:              "acc-comlink-1",
		Purpose:            "federated accord decision",
		Scope:              "swarm/arch",
		PolicyHash:         nex.Hash("policy"),
		Privacy:            nex.BallotPrivacyPublic,
		Participants:       []nex.Public{cPub, wPub, w1Pub},
		ResolveAuthorities: []string{cPub.ID()},
		Voters: []nex.TwoPhaseVoter{
			{Actor: cPub.ID(), Weight: 1},
			{Actor: wPub.ID(), Weight: 1},
			{Actor: w1Pub.ID(), Weight: 1},
		},
		GenesisOptions: []nex.AccordOption{
			{
				ID: "opt-a", Title: "option A", Priority: 1,
				Binding: nex.OptionBinding{Kind: nex.BindingDisposition, Disposition: "continue", ActionHash: nex.Hash("act-a"), ParametersHash: nex.Hash("par-a")},
			},
			{
				ID: "opt-b", Title: "option B", Priority: 2,
				Binding: nex.OptionBinding{Kind: nex.BindingDisposition, Disposition: "hold", ActionHash: nex.Hash("act-b"), ParametersHash: nex.Hash("par-b")},
			},
		},
		MaxOptions:            4,
		BallotMode:            nex.BallotSingleChoice,
		MinParticipationCount: 2,
		MinApprovalCount:      2,
		Veto:                  nex.VetoPolicy{Mode: nex.VetoDisabled},
		TieBreak:              nex.TieBreakDeadlock,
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
	_, balC, err := sCoord.CastPublicBallot(accordID, 1, map[string]nex.BallotPosition{"opt-a": nex.BallotApprove}, nex.Hash("c-rat"), 10)
	if err != nil {
		t.Fatalf("coord CastPublicBallot: %v", err)
	}
	if _, _, err := sWorker.IncomingWithAck(balC, cPub); err != nil {
		t.Fatalf("worker receive balC: %v", err)
	}
	_, balW, err := sWorker.CastPublicBallot(accordID, 1, map[string]nex.BallotPosition{"opt-a": nex.BallotApprove}, nex.Hash("w-rat"), 11)
	if err != nil {
		t.Fatalf("worker CastPublicBallot: %v", err)
	}
	if _, _, err := sCoord.IncomingWithAck(balW, wPub); err != nil {
		t.Fatalf("coord receive balW: %v", err)
	}
	idxCoord, resRaw, err := sCoord.ResolvePublicAccord(accordID, nex.Hash("decided"), 12)
	if err != nil || idxCoord.WinningOptionID != "opt-a" {
		t.Fatalf("ResolvePublicAccord: idx=%+v err=%v", idxCoord, err)
	}
	ackRes, isAck, err := sWorker.IncomingWithAck(resRaw, cPub)
	if err != nil || isAck || len(ackRes) == 0 {
		t.Fatalf("worker incoming accord resolve: isAck=%v err=%v", isAck, err)
	}
	if _, isAck2, err := sCoord.IncomingWithAck(ackRes, wPub); err != nil || !isAck2 {
		t.Fatalf("coord incoming resolve ack: isAck=%v err=%v", isAck2, err)
	}
	_, conv, err := sCoord.ViewAccord(vCoord.Spec.AccordID)
	if err != nil {
		t.Fatal(err)
	}
	if !conv[wPub.ID()].Converged {
		t.Fatalf("expected worker converged on Accord, got %+v", conv)
	}

	// 3. Verified TaskHandoffV3 over comlink-agreement-v3 envelope.
	key := bytes.Repeat([]byte{41}, 32)
	goals, err := nex.OpenGoalStore(filepath.Join(dir, "goals"), key)
	if err != nil {
		t.Fatal(err)
	}
	attempts, err := nex.OpenProtocolV3Store(filepath.Join(dir, "attempts"), key)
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
	protoID := nex.Hash("tp-v3-1")
	tProtSpec := nex.ProtocolSpecV3{
		Version:      nex.ProtocolVersionV3,
		ProtocolID:   protoID,
		Nonce:        "tp-1",
		Purpose:      "produce artifact",
		Participants: []nex.Public{cPub, wPub, w1Pub},
		Stages: []nex.StageSpec{{
			ID: "execute", Name: "Produce artifact", Kind: nex.StageKindWork, Entry: true, Terminal: true,
			AllowedWorkers: []string{wPub.ID()}, AllowedWitnesses: []string{w1Pub.ID()}, AllowedDeciders: []string{cPub.ID()},
			Quorum: &nex.WitnessQuorum{RequiredM: 1, TotalN: 1, RequiredFamilies: 1},
		}},
		ReviewPolicy: nex.GradedReviewPolicy{BlockOnCritical: true, MinAverageScore: 0.75},
	}
	specDigest, err := tProtSpec.Digest()
	if err != nil {
		t.Fatal(err)
	}
	claimReq := nex.ClaimRequest{GoalID: goalID, TaskID: tSpec.ID(), WorkerID: wPub.ID(), RequestID: "cl-1", ProtocolID: protoID, LeaseUntilHeight: 41}
	claimSig := nex.Sign(coordID, nex.ClaimSignatureDomain, claimReq)
	lease, err := cStore.Claim(claimReq, claimSig, tProtSpec, 2)
	if err != nil {
		t.Fatal(err)
	}
	hArt := nex.ArtifactRef{MediaType: "text/plain", Size: 3, Digest: nex.Hash("out-val")}
	stageRep, err := nex.SignStageReport(workerID, nex.StageReport{
		ProtocolID: protoID, SpecDigest: specDigest, StageID: "execute", WorkerID: wPub.ID(),
		ModelFamily: "anthropic", Digest: nex.Hash("rep-digest"), Summary: "produced out-val", SubmittedAt: 3,
	})
	if err != nil {
		t.Fatal(err)
	}
	chal, err := nex.ComputeReviewChallengeDigest(tProtSpec, "execute", stageRep.Digest)
	if err != nil {
		t.Fatal(err)
	}
	stageRev, err := nex.SignGradedReview(wit1ID, nex.GradedReview{
		ProtocolID: protoID, StageID: "execute", TargetDigest: stageRep.Digest, ReviewerID: w1Pub.ID(),
		ModelFamily: "google", Severity: nex.SeverityAdvisory, Approve: true, Score: 0.95,
		Assessment: "verified", ChallengeDigest: chal,
	})
	if err != nil {
		t.Fatal(err)
	}
	transcript := nex.ProtocolV3Transcript{
		ProtocolID: protoID,
		Stages:     []nex.StageExecution{{StageID: "execute", Status: nex.QuorumAccepted, Report: &stageRep, Reviews: []nex.GradedReview{stageRev}}},
	}
	if _, err := attempts.RecordTranscript(protoID, transcript, nil, nex.TrustedSoDContextV3{}); err != nil {
		t.Fatal(err)
	}
	trDigest, err := nex.ComputeProtocolV3TranscriptDigest(tProtSpec, transcript)
	if err != nil {
		t.Fatal(err)
	}
	terminal, err := nex.SignTaskTerminalBindingV3(coordID, nex.TaskTerminalBindingV3{
		GoalID: goalID, TaskID: tSpec.ID(), AuthorityID: cPub.ID(), WorkerID: wPub.ID(),
		ProtocolID: protoID, SpecDigest: specDigest, TranscriptDigest: trDigest,
		Generation: 1, FinalizedAtHeight: 8, SelectedStageID: "execute", SelectedReportDigest: stageRep.Digest,
		Outcome: nex.TaskAccepted, ProtocolPhase: "complete", ResolutionOutcome: "accept",
		WorkOutcome: nex.WorkCompleted, Disposition: nex.DispositionContinue, ReasonHash: nex.Hash("done"),
		Manifest:  &nex.EvidenceManifest{MethodHash: nex.Hash("m"), Outputs: []nex.NamedArtifact{{Name: "out", Ref: hArt}}},
		Artifacts: []nex.TaskArtifact{{Slot: "out", Digest: hArt.Digest}},
	})
	if err != nil {
		t.Fatal(err)
	}
	pIdx, err := attempts.Finalize(protoID, cPub, terminal, nil, nex.TrustedSoDContextV3{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cStore.Finalize(lease, pIdx.TerminalHead, 8); err != nil {
		t.Fatal(err)
	}
	claimV3, err := nex.SignTaskClaimV3(coordID, nex.TaskClaimV3{
		GoalID: goalID, TaskID: tSpec.ID(), AuthorityID: cPub.ID(), WorkerID: wPub.ID(),
		RequestID: claimReq.RequestID, ProtocolID: protoID, SpecDigest: specDigest,
		Generation: lease.Generation, LeaseUntilHeight: lease.LeaseUntilHeight,
	})
	if err != nil {
		t.Fatal(err)
	}
	handoff, err := cStore.ExportHandoffV3(claimV3, pIdx.TerminalHead, nex.TrustedSoDContextV3{})
	if err != nil {
		t.Fatal(err)
	}
	wantHash := nex.Hash(handoff.Result)
	pins := nex.TaskHandoffV3Pins{
		ExpectedGoalID: goalID, ExpectedTaskID: tSpec.ID(), ExpectedAuthority: cPub.ID(), ExpectedResultHash: wantHash,
	}
	res, hRaw, err := sCoord.PrepareHandoff(handoff, pins)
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
