package endpoint

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/WillBeebe/comlink/actioncard"
	"github.com/WillBeebe/comlink/delivery"
	"github.com/WillBeebe/nexum/v3/circuit"
)

func TestNativeTrustBoundaries(t *testing.T) {
	n := NewNative(filepath.Join(t.TempDir(), "profile.json"), "", "https://example.invalid/mcp")
	if err := n.SaveContact("bad", "+15555555555", true); err == nil {
		t.Fatal("accepted SMS number")
	}
	peer := strings.Repeat("a", 128)
	if err := n.SaveContact("Alice", peer, true); err != nil {
		t.Fatal(err)
	}
	if err := n.SaveContact("Alice", strings.Repeat("b", 128), true); err == nil {
		t.Fatal("silently replaced trusted number")
	}
	if err := n.Act("answer", ""); err == nil {
		t.Fatal("answered absent call")
	}
	if err := n.Agree("call", `{"card_id":"c1","action_id":"approve","nonce":"n1"}`); err == nil {
		t.Fatal("agreed on absent call")
	}
	n.peer = peer
	n.call = "call"
	n.accepted = false
	n.events <- Event{Type: "say", Call: "call", Packet: circuit.Packet{From: peer}, Text: "unaccepted"}
	if raw, err := n.NextEvent(); err != nil || raw != "" {
		t.Fatal("exposed unaccepted text", err)
	}
	n.accepted = true
	n.events <- Event{Type: "say", Call: "other", Packet: circuit.Packet{From: peer}, Text: "stale"}
	if raw, err := n.NextEvent(); err != nil || raw != "" {
		t.Fatal("exposed other call text", err)
	}
	n.events <- Event{Type: "say", Call: "call", Packet: circuit.Packet{From: peer, Key: []byte("secret")}, Text: "hello"}
	raw, err := n.NextEvent()
	if err != nil {
		t.Fatal(err)
	}
	var event map[string]any
	if json.Unmarshal([]byte(raw), &event) != nil || event["text"] != "hello" || event["packet"] != nil || strings.Contains(raw, "secret") {
		t.Fatal("unsafe event projection")
	}
	if err = n.SaveContact("Alice", peer, false); err != nil {
		t.Fatal(err)
	}
	n.events <- Event{Type: "say", Call: "call", Packet: circuit.Packet{From: peer}, Text: "revoked"}
	if raw, err = n.NextEvent(); err != nil || raw != "" {
		t.Fatal("exposed revoked text", err)
	}
}

func TestNativeActionCardDecodeAndAgreeEd25519(t *testing.T) {
	r := newReceiveRig(t)
	acceptCall(t, r)
	ownerPub, err := r.callee.Config.Identity.Public()
	if err != nil {
		t.Fatal(err)
	}
	n := NewNative(filepath.Join(t.TempDir(), "native.json"), "", "https://example.invalid/mcp")
	n.phone = r.callee
	n.call = r.state.ID
	n.peer = r.caller.Config.Credential.Number
	n.accepted = true
	r.callee.notify = func(e Event) { n.events <- e }

	// Untrusted peer cannot send ActionCards or receive Agree().
	if err := n.Agree(r.state.ID, `{"card_id":"esc-1","action_id":"approve","nonce":"n1"}`); err == nil {
		t.Fatal("agreed with untrusted peer")
	}
	if err := n.SaveContact("Bridge", r.caller.Config.Credential.Number, true); err != nil {
		t.Fatal(err)
	}

	// Send encrypted ActionCard from peer to Native.
	card := actioncard.ActionCard{
		Schema:   actioncard.ActionCardSchema,
		ID:       "esc-1",
		Kind:     "accord_deadlocked",
		SwarmID:  "swm-1",
		TaskName: "t10",
		GateID:   "gate-1",
		Title:    "Accord deadlocked",
		Summary:  "Choose next action",
		Actions: []actioncard.ActionOption{
			{ID: "approve", Label: "Approve", Style: "primary"},
			{ID: "deny", Label: "Deny", Style: "destructive"},
		},
		Nonce: "nonce-77",
	}
	cardWire, err := card.MarshalWire()
	if err != nil {
		t.Fatal(err)
	}
	from := r.caller.calls[r.state.ID]
	pkt := circuit.Packet{
		Kind: "comlink.circuit", Call: r.state.ID, Epoch: r.state.Dial.Epoch,
		From: r.caller.Config.Credential.Number, To: r.callee.Config.Credential.Number,
		Type: "say", Seq: from.State.Sequences[r.caller.Config.Credential.Number] + 1, Previous: from.State.Head,
	}
	if err := circuit.Seal(from.Key, []byte(cardWire), &pkt, r.caller.Config.Identity); err != nil {
		t.Fatal(err)
	}
	next, err := circuit.Apply(from.State, pkt)
	if err != nil {
		t.Fatal(err)
	}
	from.State = next
	r.callee.receive(Event{Type: "say", Packet: pkt})

	rawEv, err := n.NextEvent()
	if err != nil || rawEv == "" {
		t.Fatalf("NextEvent failed: raw=%q err=%v", rawEv, err)
	}
	var projected struct {
		Type       string                 `json:"type"`
		Call       string                 `json:"call"`
		Peer       string                 `json:"peer"`
		Text       string                 `json:"text"`
		ActionCard *actioncard.ActionCard `json:"action_card"`
	}
	if err := json.Unmarshal([]byte(rawEv), &projected); err != nil {
		t.Fatal(err)
	}
	if projected.Type != "action_card" || projected.Text != "" || projected.ActionCard == nil || projected.ActionCard.ID != "esc-1" {
		t.Fatalf("unexpected projected ActionCard event: %+v", projected)
	}

	// Malformed ActionCard drops fail-closed instead of leaking into text.
	badPkt := circuit.Packet{
		Kind: "comlink.circuit", Call: r.state.ID, Epoch: r.state.Dial.Epoch,
		From: r.caller.Config.Credential.Number, To: r.callee.Config.Credential.Number,
		Type: "say", Seq: from.State.Sequences[r.caller.Config.Credential.Number] + 1, Previous: from.State.Head,
	}
	if err := circuit.Seal(from.Key, []byte(actioncard.ActionCardWirePrefix+`{"id":"bad"}`), &badPkt, r.caller.Config.Identity); err != nil {
		t.Fatal(err)
	}
	from.State, _ = circuit.Apply(from.State, badPkt)
	r.callee.receive(Event{Type: "say", Packet: badPkt})
	if rawBad, err := n.NextEvent(); err != nil || rawBad != "" {
		t.Fatalf("malformed ActionCard leaked: %q (%v)", rawBad, err)
	}

	// Wire packetSubmit to capture encrypted Agree() transmission and unseal on peer.
	var captured []string
	r.callee.packetSubmit = func(_ context.Context, call, action, text string) (delivery.Envelope, error) {
		if action != "say" || call != r.state.ID {
			t.Fatalf("unexpected agree submit action=%q call=%q", action, call)
		}
		captured = append(captured, text)
		return delivery.Accepted(call, 1), nil
	}
	if err := n.Agree("wrong-call", `{"card_id":"esc-1","action_id":"approve","nonce":"nonce-77"}`); err == nil {
		t.Fatal("accepted wrong callID")
	}
	if err := n.Agree(r.state.ID, `{"card_id":"esc-1","action_id":"approve","text":"Ship it","nonce":"nonce-77"}`); err != nil {
		t.Fatalf("Native.Agree failed: %v", err)
	}
	if len(captured) != 1 {
		t.Fatalf("expected 1 transmitted reply, got %d", len(captured))
	}
	reply, isReply, err := actioncard.ParseActionCardReplyWire(captured[0])
	if err != nil || !isReply {
		t.Fatalf("actioncard.ParseActionCardReplyWire: isReply=%v err=%v", isReply, err)
	}
	if err := actioncard.VerifyActionCardReply(reply, ownerPub); err != nil {
		t.Fatalf("actioncard.VerifyActionCardReply failed: %v", err)
	}
	if reply.CardID != "esc-1" || reply.ActionID != "approve" || reply.CallID != r.state.ID || reply.SignerNumber != r.callee.Config.Credential.Number {
		t.Fatalf("unexpected reply payload: %+v", reply)
	}
}
