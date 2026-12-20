package handset_test

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"sync"
	"testing"

	"github.com/WillBeebe/comlink/delivery"
	"github.com/WillBeebe/comlink/handset"
	"github.com/WillBeebe/comlink/internal/nexumtools"
	"github.com/WillBeebe/nexum/v3/circuit"
	"github.com/WillBeebe/nexum/v3/nex"
	"github.com/WillBeebe/nexum/v3/session"
)

func TestMultiCallConcurrencyBroadcastAndChunkedAgree(t *testing.T) {
	dir := t.TempDir()
	mother, err := circuit.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	motherPub, _ := mother.Public()
	roots := map[string]string{"mother00": string(motherPub.Signing)}
	_ = roots

	// Build 1 coordinator handset with maxCalls=4 and 3 peer handsets (worker + 2 witnesses)
	// wired via in-memory authenticated packet delivery to exercise real circuit.Seal/Unseal,
	// parallel BroadcastData, multi-witness block_fast, and >64 KiB agree chunking under -race.
	makePhone := func(name string, maxCalls int) (*handset.Phone, *session.Session, chan handset.Event) {
		id, err := circuit.NewIdentity()
		if err != nil {
			t.Fatal(err)
		}
		pub, _ := id.Public()
		num := "mother00" + string(bytes.Repeat([]byte(name[:1]), 120))
		cred, err := circuit.Mint(mother, num, pub)
		if err != nil {
			t.Fatal(err)
		}
		evCh := make(chan handset.Event, 64)
		p := handset.NewTestPhone(handset.Config{Identity: id, Credential: cred}, maxCalls, func(e handset.Event) { evCh <- e })
		sess, err := session.Open(filepath.Join(dir, name+".json"), id, num)
		if err != nil {
			t.Fatal(err)
		}
		sess.SetHeight(func() uint64 { return 2 })
		nexumtools.AttachSession(p, sess)
		return p, sess, evCh
	}

	coord, coordSess, _ := makePhone("c", 4)
	worker, workerSess, workerEv := makePhone("w", 1)
	wit1, wit1Sess, wit1Ev := makePhone("a", 1)
	wit2, wit2Sess, wit2Ev := makePhone("b", 1)
	_ = workerSess

	// Pair each peer with coordinator on an independent E2EE circuit simultaneously (3 concurrent calls!).
	peers := []*handset.Phone{worker, wit1, wit2}
	callIDs := make([]string, len(peers))
	for i, peer := range peers {
		aPriv, _ := circuit.Ephemeral()
		bPriv, _ := circuit.Ephemeral()
		cid := circuit.RandomID()
		epoch := circuit.SessionEpoch("test-epoch")
		dialPkt := circuit.Packet{
			Kind: "comlink.circuit", Call: cid, Epoch: epoch,
			From: coord.Config.Credential.Number, To: peer.Config.Credential.Number,
			Type: "dial", Seq: 1, Key: aPriv.PublicKey().Bytes(),
		}
		dialPkt.Sign(coord.Config.Identity)
		st, err := circuit.Open(coord.Config.Credential, peer.Config.Credential, dialPkt)
		if err != nil {
			t.Fatal(err)
		}
		ansPkt := circuit.Packet{
			Kind: "comlink.circuit", Call: cid, Epoch: epoch,
			From: peer.Config.Credential.Number, To: coord.Config.Credential.Number,
			Type: "answer", Seq: 1, Previous: st.Head, Key: bPriv.PublicKey().Bytes(),
		}
		ansPkt.Sign(peer.Config.Identity)
		st2, err := circuit.Apply(st, ansPkt)
		if err != nil {
			t.Fatal(err)
		}
		keyA, err := circuit.Key(aPriv, ansPkt.Key, st2)
		if err != nil {
			t.Fatal(err)
		}
		keyB, err := circuit.Key(bPriv, dialPkt.Key, st2)
		if err != nil {
			t.Fatal(err)
		}
		coord.SetLiveCallForTest(cid, st2, keyA)
		peer.SetLiveCallForTest(cid, st2, keyB)
		callIDs[i] = cid
	}

	// Route coord's sealed packets directly to the target peer's receive() method.
	peerByCall := map[string]*handset.Phone{callIDs[0]: worker, callIDs[1]: wit1, callIDs[2]: wit2}
	var deliverMu sync.Mutex
	coord.SetPacketSubmitForTest(func(ctx context.Context, call, action, text string) (delivery.Envelope, error) {
		pkt, err := coord.SealNextForTest(call, action, []byte(text))
		if err != nil {
			return delivery.Local(delivery.NotSubmitted, call, pkt.Seq, err), err
		}
		deliverMu.Lock()
		peerByCall[call].ReceiveForTest(handset.Event{Type: action, Call: call, Packet: pkt})
		deliverMu.Unlock()
		return delivery.Accepted(call, pkt.Seq), nil
	})

	// 1. Open multi-witness (2 witnesses) V3 agreement and broadcast in parallel across all 3 circuits!
	wPub, _ := worker.Config.Identity.Public()
	w1Pub, _ := wit1.Config.Identity.Public()
	w2Pub, _ := wit2.Config.Identity.Public()
	blockCrit := true
	resp, openRaw, err := coordSess.OpenMultiWitnessTerms(
		wPub, []nex.Public{w1Pub, w2Pub},
		"federated multi-witness", "fed-1",
		&session.Terms{StageID: "execute", RequiredWitnessesM: 2, RequiredFamilies: 1, BlockOnCritical: &blockCrit},
	)
	if err != nil {
		t.Fatalf("OpenMultiWitnessTerms: %v", err)
	}
	targets := map[string][][]byte{
		callIDs[0]: {openRaw},
		callIDs[1]: {openRaw},
		callIDs[2]: {openRaw},
	}
	bcRes := coord.BroadcastData(context.Background(), targets, 3)
	for _, cid := range callIDs {
		r := bcRes[cid]
		if r.Error != "" || r.EnvelopesSent != 1 {
			t.Fatalf("BroadcastData(%s) failed: %+v", cid, r)
		}
	}
	for _, ch := range []chan handset.Event{workerEv, wit1Ev, wit2Ev} {
		ev := <-ch
		if ev.Type != "agreement" || ev.Text != "" {
			t.Fatalf("expected agreement event with empty text, got %+v", ev)
		}
	}
	// Both witnesses should now hold the exact multi-witness protocol locally!
	if _, _, err := wit1Sess.View(resp.AgreementID); err != nil {
		t.Fatalf("wit1 missing broadcasted protocol: %v", err)
	}
	if _, _, err := wit2Sess.View(resp.AgreementID); err != nil {
		t.Fatalf("wit2 missing broadcasted protocol: %v", err)
	}

	// 2. Oversized >64 KiB comlink-agreement-v3 PublicAccordV3Spec (32 options binding multi-stage ProtocolSpecV3 -> >64 KiB) chunks transparently over `agree`!
	cPub, _ := coord.Config.Identity.Public()
	opts := make([]nex.AccordOption, 0, 32)
	for i := 0; i < 32; i++ {
		tag := "opt-" + string(rune('a'+i/10)) + string(rune('0'+i%10))
		ps := nex.ProtocolSpecV3{
			Version:      nex.ProtocolVersionV3,
			ProtocolID:   nex.Hash("proto:" + tag),
			Nonce:        "p-" + tag,
			Purpose:      "execute candidate branch " + tag + " with full multi-stage multi-witness verification",
			Participants: []nex.Public{cPub, wPub, w1Pub, w2Pub},
			Stages: []nex.StageSpec{
				{
					ID:               "prepare",
					Name:             "Prepare inputs and environment for branch " + tag,
					Kind:             nex.StageKindWork,
					Entry:            true,
					AllowedWorkers:   []string{wPub.ID()},
					AllowedWitnesses: []string{w1Pub.ID(), w2Pub.ID()},
					AllowedDeciders:  []string{cPub.ID()},
					Quorum:           &nex.WitnessQuorum{RequiredM: 2, TotalN: 2, RequiredFamilies: 1},
				},
				{
					ID:               "execute",
					Name:             "Execute candidate computation for branch " + tag,
					Kind:             nex.StageKindWork,
					AllowedWorkers:   []string{wPub.ID()},
					AllowedWitnesses: []string{w1Pub.ID(), w2Pub.ID()},
					AllowedDeciders:  []string{cPub.ID()},
					Quorum:           &nex.WitnessQuorum{RequiredM: 2, TotalN: 2, RequiredFamilies: 1},
				},
				{
					ID:               "verify",
					Name:             "Verify reproducibility and outputs for branch " + tag,
					Kind:             nex.StageKindWork,
					Terminal:         true,
					AllowedWorkers:   []string{wPub.ID()},
					AllowedWitnesses: []string{w1Pub.ID(), w2Pub.ID()},
					AllowedDeciders:  []string{cPub.ID()},
					Quorum:           &nex.WitnessQuorum{RequiredM: 2, TotalN: 2, RequiredFamilies: 1},
				},
			},
			Transitions: []nex.TransitionRule{
				{From: "prepare", To: "execute", Condition: nex.TransitionAlways, Label: "prepare to execute"},
				{From: "execute", To: "verify", Condition: nex.TransitionAlways, Label: "execute to verify"},
			},
			ReviewPolicy: nex.GradedReviewPolicy{BlockOnCritical: true, MinAverageScore: 0.75},
		}
		opts = append(opts, nex.AccordOption{
			ID:       tag,
			Title:    "Candidate branch " + tag + " full verification",
			Priority: uint32(i + 1),
			Binding:  nex.OptionBinding{Kind: nex.BindingProtocolSpecV3, ProtocolSpecV3: &ps},
		})
	}
	accordID := nex.Hash("big-chunked-accord-v3")
	bigAccord := nex.PublicAccordV3Spec{
		WireGeneration:        nex.WireGenerationV3,
		WireSchema:            nex.WireSchemaV3,
		WireKind:              nex.WireKindAccordPublicV3,
		AccordID:              accordID,
		Nonce:                 "big-chunked-accord",
		Purpose:               "verify >64KiB chunked agree transport",
		Scope:                 "swarm/chunk",
		PolicyHash:            nex.Hash("policy-chunk"),
		Privacy:               nex.BallotPrivacyPublic,
		Participants:          []nex.Public{cPub, wPub},
		ResolveAuthorities:    []string{cPub.ID()},
		Voters:                []nex.TwoPhaseVoter{{Actor: cPub.ID(), Weight: 1}, {Actor: wPub.ID(), Weight: 1}},
		GenesisOptions:        opts,
		MaxOptions:            len(opts),
		BallotMode:            nex.BallotSingleChoice,
		MinParticipationCount: 1,
		MinApprovalCount:      1,
		Veto:                  nex.VetoPolicy{Mode: nex.VetoDisabled},
		TieBreak:              nex.TieBreakDeadlock,
	}
	accView, bigRaw, err := coordSess.OpenAccord(bigAccord)
	if err != nil {
		t.Fatalf("OpenAccord(big): %v", err)
	}
	if len(bigRaw) <= circuit.MaxText {
		rawLen, _ := json.Marshal(bigAccord)
		t.Fatalf("expected >64 KiB envelope for chunking test, got %d (spec=%d)", len(bigRaw), len(rawLen))
	}
	if _, err := coord.SendData(context.Background(), callIDs[0], bigRaw); err != nil {
		t.Fatalf("SendData(chunked): %v", err)
	}
	ev := <-workerEv
	if ev.Type != "agreement" || ev.Text != "" {
		t.Fatalf("expected reassembled agreement event on worker, got %+v", ev)
	}
	if _, _, err := coordSess.CastPublicBallot(accordID, 1, map[string]nex.BallotPosition{opts[0].ID: nex.BallotApprove}, nex.Hash("pick-opt-a0"), 100); err != nil {
		t.Fatalf("CastPublicBallot: %v", err)
	}
	idxC, resRaw, err := coordSess.ResolvePublicAccord(accordID, nex.Hash("resolve-big"), 101)
	if err != nil {
		t.Fatalf("ResolvePublicAccord: %v", err)
	}
	if _, err := coord.SendData(context.Background(), callIDs[0], resRaw); err != nil {
		t.Fatalf("SendData(resolve): %v", err)
	}
	evRes := <-workerEv
	if evRes.Type != "agreement" || evRes.Text != "" {
		t.Fatalf("expected resolve agreement event on worker, got %+v", evRes)
	}
	gotView, _, err := workerSess.ViewAccord(accView.Spec.AccordID)
	if err != nil || gotView.AccordID != accView.Spec.AccordID || gotView.Head != idxC.Head {
		t.Fatalf("worker did not persist chunked Accord: view=%+v err=%v", gotView, err)
	}
}
