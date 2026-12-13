package handset

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"sync"
	"testing"

	"github.com/WillBeebe/comlink/internal/agreement"
	"github.com/WillBeebe/comlink/internal/delivery"
	"github.com/WillBeebe/nexum/v3/circuit"
	"github.com/WillBeebe/nexum/v3/nex"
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
	// parallel BroadcastAgreements, multi-witness block_fast, and >64 KiB agree chunking under -race.
	makePhone := func(name string, maxCalls int) (*Phone, *agreement.Session, chan Event) {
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
		evCh := make(chan Event, 64)
		p := &Phone{
			Config:   Config{Identity: id, Credential: cred},
			maxCalls: maxCalls,
			calls:    map[string]*liveCall{},
			notify:   func(e Event) { evCh <- e },
			done:     make(chan struct{}),
		}
		sess, err := agreement.Open(filepath.Join(dir, name+".json"), id, num)
		if err != nil {
			t.Fatal(err)
		}
		sess.SetHeight(func() uint64 { return 2 })
		p.AttachAgreements(sess)
		return p, sess, evCh
	}

	coord, coordSess, _ := makePhone("c", 4)
	worker, workerSess, workerEv := makePhone("w", 1)
	wit1, wit1Sess, wit1Ev := makePhone("a", 1)
	wit2, wit2Sess, wit2Ev := makePhone("b", 1)
	_ = workerSess

	// Pair each peer with coordinator on an independent E2EE circuit simultaneously (3 concurrent calls!).
	peers := []*Phone{worker, wit1, wit2}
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
		coord.mu.Lock()
		coord.calls[cid] = &liveCall{State: st2, Key: keyA}
		coord.mu.Unlock()
		peer.mu.Lock()
		peer.calls[cid] = &liveCall{State: st2, Key: keyB}
		peer.mu.Unlock()
		callIDs[i] = cid
	}

	// Route coord's sealed packets directly to the target peer's receive() method.
	peerByCall := map[string]*Phone{callIDs[0]: worker, callIDs[1]: wit1, callIDs[2]: wit2}
	var deliverMu sync.Mutex
	coord.packetSubmit = func(ctx context.Context, call, action, text string) (delivery.Envelope, error) {
		coord.mu.Lock()
		c := coord.calls[call]
		coord.mu.Unlock()
		c.opMu.Lock()
		defer c.opMu.Unlock()
		coord.mu.Lock()
		pkt := circuit.Packet{
			Kind: "comlink.circuit", Call: call, Epoch: c.State.Dial.Epoch,
			From: coord.Config.Credential.Number, To: c.State.Callee.Number,
			Type: action, Seq: c.State.Sequences[coord.Config.Credential.Number] + 1, Previous: c.State.Head,
		}
		if err := circuit.Seal(c.Key, []byte(text), &pkt, coord.Config.Identity); err != nil {
			coord.mu.Unlock()
			return delivery.Local(delivery.NotSubmitted, call, pkt.Seq, err), err
		}
		next, err := circuit.Apply(c.State, pkt)
		if err != nil {
			coord.mu.Unlock()
			return delivery.Local(delivery.NotSubmitted, call, pkt.Seq, err), err
		}
		c.State = next
		coord.mu.Unlock()

		deliverMu.Lock()
		peerByCall[call].receive(Event{Type: action, Call: call, Packet: pkt})
		deliverMu.Unlock()
		return delivery.Accepted(call, pkt.Seq), nil
	}

	// 1. Open multi-witness (2 witnesses) + block_fast agreement and broadcast in parallel across all 3 circuits!
	wPub, _ := worker.Config.Identity.Public()
	w1Pub, _ := wit1.Config.Identity.Public()
	w2Pub, _ := wit2.Config.Identity.Public()
	resp, openRaw, err := coordSess.OpenMultiWitnessTerms(
		wPub, []nex.Public{w1Pub, w2Pub},
		"federated multi-witness", "verified output", "swarm/fed", "fed-1",
		&agreement.Terms{Version: nex.ProtocolVersionV2, DissentPolicy: "block_fast"},
	)
	if err != nil {
		t.Fatalf("OpenMultiWitnessTerms: %v", err)
	}
	targets := map[string][][]byte{
		callIDs[0]: {openRaw},
		callIDs[1]: {openRaw},
		callIDs[2]: {openRaw},
	}
	bcRes := coord.BroadcastAgreements(context.Background(), targets, 3)
	for _, cid := range callIDs {
		r := bcRes[cid]
		if r.Error != "" || r.EnvelopesSent != 1 {
			t.Fatalf("BroadcastAgreements(%s) failed: %+v", cid, r)
		}
	}
	for _, ch := range []chan Event{workerEv, wit1Ev, wit2Ev} {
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

	// 2. Oversized >64 KiB comlink-agreement-v2 AccordSpec (30 options binding ProtocolSpecs -> >75 KiB) chunks transparently over `agree`!
	cPub, _ := coord.Config.Identity.Public()
	opts := make([]nex.AccordOption, 0, 30)
	for i := 0; i < 30; i++ {
		tag := "opt-" + string(rune('a'+i/10)) + string(rune('0'+i%10))
		ps := nex.ProtocolSpec{
			Version: nex.ProtocolVersionV2, Nonce: "p-" + tag, Purpose: "execute candidate branch " + tag + " with full multi-witness verification",
			IntendedOutcome: "verified artifact for " + tag, Scope: "swarm/chunk/" + tag,
			SpecificationHash: nex.Hash("spec:" + tag), AcceptanceHash: nex.Hash("acc:" + tag), FailurePolicyHash: nex.Hash("fail:" + tag),
			Initiator: cPub.ID(), Participants: []nex.Public{cPub, wPub, w1Pub, w2Pub},
			Roles: []nex.RoleGrant{
				{ID: "owner", Actor: cPub.ID(), Label: "owner", Scope: "swarm/chunk/" + tag, Permissions: []nex.ProtocolPermission{nex.PermitCommit, nex.PermitDecide, nex.PermitReturn}, ExpiresAtHeight: 40, LimitsHash: nex.Hash("lo:" + tag), EvidenceObligation: nex.Hash("eo:" + tag)},
				{ID: "worker", Actor: wPub.ID(), Label: "worker", Scope: "swarm/chunk/" + tag, Permissions: []nex.ProtocolPermission{nex.PermitWork, nex.PermitReturn}, ExpiresAtHeight: 40, LimitsHash: nex.Hash("lw:" + tag), EvidenceObligation: nex.Hash("ew:" + tag)},
				{ID: "witness-0", Actor: w1Pub.ID(), Label: "witness-0", Scope: "swarm/chunk/" + tag, Permissions: []nex.ProtocolPermission{nex.PermitReview}, ExpiresAtHeight: 40, LimitsHash: nex.Hash("lv0:" + tag), EvidenceObligation: nex.Hash("ev0:" + tag)},
				{ID: "witness-1", Actor: w2Pub.ID(), Label: "witness-1", Scope: "swarm/chunk/" + tag, Permissions: []nex.ProtocolPermission{nex.PermitReview}, ExpiresAtHeight: 40, LimitsHash: nex.Hash("lv1:" + tag), EvidenceObligation: nex.Hash("ev1:" + tag)},
			},
			WorkByHeight: 20, ReturnByHeight: 40, RequiredWitnesses: []string{w1Pub.ID(), w2Pub.ID()},
			DissentPolicy: "block_fast", MaxEvents: 16,
			Return: nex.ReturnRequirements{SuccessArtifacts: []string{"artifact-a", "artifact-b"}, FailureArtifacts: []string{"failure-log"}, AllowedDisposition: []string{"continue", "retry", "refuse"}},
		}
		opts = append(opts, nex.AccordOption{
			ID:       tag,
			Title:    "Candidate branch " + tag,
			Priority: uint32(i + 1),
			Binding:  nex.OptionBinding{Kind: nex.BindingProtocolSpec, ProtocolSpec: &ps},
		})
	}
	bigAccord := nex.AccordSpec{
		Version:      nex.AccordVersion,
		Nonce:        "big-chunked-accord",
		Purpose:      "verify >64KiB chunked agree transport",
		Scope:        "swarm/chunk",
		PolicyHash:   nex.Hash("policy-chunk"),
		Participants: []nex.Public{cPub, wPub},
		Roles: []nex.AccordRoleGrant{
			{ID: "rc", Actor: cPub.ID(), Scope: "swarm/chunk", Permissions: []nex.AccordPermission{nex.AccordPermitVote, nex.AccordPermitResolve}, Weight: 1, ExpiresAtHeight: 40, LimitsHash: nex.Hash("l")},
			{ID: "rw", Actor: wPub.ID(), Scope: "swarm/chunk", Permissions: []nex.AccordPermission{nex.AccordPermitVote}, Weight: 1, ExpiresAtHeight: 40, LimitsHash: nex.Hash("l")},
		},
		Options:         opts,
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
		MaxEvents: 32,
	}
	accView, bigRaw, err := coordSess.OpenAccord(bigAccord)
	if err != nil {
		t.Fatalf("OpenAccord(big): %v", err)
	}
	if len(bigRaw) <= circuit.MaxText {
		rawLen, _ := json.Marshal(bigAccord)
		t.Fatalf("expected >64 KiB envelope for chunking test, got %d (spec=%d)", len(bigRaw), len(rawLen))
	}
	if _, err := coord.SendAgreementBytes(context.Background(), callIDs[0], bigRaw); err != nil {
		t.Fatalf("SendAgreementBytes(chunked): %v", err)
	}
	ev := <-workerEv
	if ev.Type != "agreement" || ev.Text != "" {
		t.Fatalf("expected reassembled agreement event on worker, got %+v", ev)
	}
	gotView, _, err := workerSess.ViewAccord(accView.ID)
	if err != nil || gotView.ID != accView.ID {
		t.Fatalf("worker did not persist chunked Accord: view=%+v err=%v", gotView, err)
	}
}
