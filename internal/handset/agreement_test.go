package handset

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/WillBeebe/comlink/internal/agreement"
	"github.com/WillBeebe/comlink/internal/delivery"

	"github.com/WillBeebe/nexum/v3/circuit"
)

func TestReceiveSpeechStaysSpeechAndAgreementHasEmptyText(t *testing.T) {
	r := newReceiveRig(t)
	acceptCall(t, r)
	profile := filepath.Join(t.TempDir(), "handset.json")
	sess, err := agreement.Open(profile, r.callee.Config.Identity, r.callee.Config.Credential.Number)
	if err != nil {
		t.Fatal(err)
	}
	r.callee.AttachAgreements(sess)
	callerSess, err := agreement.Open(filepath.Join(t.TempDir(), "caller.json"), r.caller.Config.Identity, r.caller.Config.Credential.Number)
	if err != nil {
		t.Fatal(err)
	}
	_, raw, err := callerSess.OpenAgreement(r.callee.Config.Credential.Owner, "return evidence", "a recorded result", "research/reproducibility", "speech-isolation")
	if err != nil {
		t.Fatal(err)
	}

	say := func(kind string, text []byte) Event {
		t.Helper()
		from := r.caller.calls[r.state.ID]
		packet := circuit.Packet{Kind: "comlink.circuit", Call: r.state.ID, Epoch: r.state.Dial.Epoch, From: r.caller.Config.Credential.Number, To: r.callee.Config.Credential.Number, Type: kind, Seq: from.State.Sequences[r.caller.Config.Credential.Number] + 1, Previous: from.State.Head}
		if err := circuit.Seal(from.Key, text, &packet, r.caller.Config.Identity); err != nil {
			t.Fatal(err)
		}
		next, err := circuit.Apply(from.State, packet)
		if err != nil {
			t.Fatal(err)
		}
		from.State = next
		r.callee.receive(Event{Type: kind, Packet: packet, Text: "relay must not supply this"})
		return r.calleeEvents[len(r.calleeEvents)-1]
	}
	got := say("say", []byte("hello from the peer"))
	if got.Type != "say" || got.Text != "hello from the peer" {
		t.Fatalf("speech changed: type %s text %q", got.Type, got.Text)
	}
	got = say("agree", raw)
	if got.Type != "agreement" || got.Text != "" {
		t.Fatalf("agreement leaked into speech: type %s text %q", got.Type, got.Text)
	}
	if _, _, err := sess.View(protocolID(t, raw)); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(profile + ".outbox")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		body, err := os.ReadFile(filepath.Join(profile+".outbox", entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(body, []byte("hello from the peer")) {
			t.Fatal("speech was written to the outbox")
		}
	}
	if len(r.callee.calls) == 0 {
		t.Fatal("agreement packet closed the call")
	}
}

func TestReceiveNonEnvelopeAgreePacketIsDropped(t *testing.T) {
	r := newReceiveRig(t)
	acceptCall(t, r)
	before := len(r.calleeEvents)
	from := r.caller.calls[r.state.ID]
	packet := circuit.Packet{
		Kind:     "comlink.circuit",
		Call:     r.state.ID,
		Epoch:    r.state.Dial.Epoch,
		From:     r.caller.Config.Credential.Number,
		To:       r.callee.Config.Credential.Number,
		Type:     "agree",
		Seq:      from.State.Sequences[r.caller.Config.Credential.Number] + 1,
		Previous: from.State.Head,
	}
	if err := circuit.Seal(from.Key, []byte("not an agreement envelope"), &packet, r.caller.Config.Identity); err != nil {
		t.Fatal(err)
	}
	next, err := circuit.Apply(from.State, packet)
	if err != nil {
		t.Fatal(err)
	}
	from.State = next
	r.callee.receive(Event{Type: "agree", Packet: packet, Text: "relay must not supply this"})
	if len(r.calleeEvents) != before {
		t.Fatalf("non-envelope agree packet emitted unexpected event: %+v", r.calleeEvents[before:])
	}
}

func TestAgreementReconcileResendsStoredBytesAfterUnknown(t *testing.T) {
	r := newReceiveRig(t)
	acceptCall(t, r)
	var said []string
	r.caller.packetSubmit = func(_ context.Context, call, action, text string) (delivery.Envelope, error) {
		if action != "agree" {
			t.Fatalf("agreement used %s", action)
		}
		said = append(said, text)
		if len(said) < 3 {
			env := delivery.Local(delivery.Unknown, call, uint64(len(said)), context.DeadlineExceeded)
			return env, delivery.Wrap(env, context.DeadlineExceeded)
		}
		return delivery.Accepted(call, uint64(len(said))), nil
	}
	profile := filepath.Join(t.TempDir(), "handset.json")
	sess, err := agreement.Open(profile, r.caller.Config.Identity, r.caller.Config.Credential.Number)
	if err != nil {
		t.Fatal(err)
	}
	r.caller.AttachAgreements(sess)
	peer, dest, err := r.caller.acceptedPeer(r.state.ID)
	if err != nil {
		t.Fatal(err)
	}
	_, raw, err := sess.OpenAgreement(peer, "return evidence", "a recorded result", "research/reproducibility", "lost-packet")
	if err != nil {
		t.Fatal(err)
	}
	if env, err := sendAgreement(context.Background(), r.caller, r.state.ID, raw); env.Outcome != delivery.Unknown {
		t.Fatalf("open delivery %s err %v", env.Outcome, err)
	}
	resp, signed, send, err := sess.Apply(agreement.ApplyInput{ProtocolID: protocolID(t, raw), Request: "a-admit", Action: "admit", Destination: dest})
	if err != nil || !send {
		t.Fatalf("apply %+v send %v err %v", resp, send, err)
	}
	if env, err := sendAgreement(context.Background(), r.caller, r.state.ID, signed); env.Outcome != delivery.Unknown {
		t.Fatalf("lost response was %s err %v", env.Outcome, err)
	}
	again, againRaw, err := sess.Reconcile("a-admit", true)
	if err != nil || again.ReceiptHead != resp.ReceiptHead {
		t.Fatalf("reconcile %+v err %v", again, err)
	}
	env, err := sendAgreement(context.Background(), r.caller, r.state.ID, againRaw)
	if err != nil || env.Outcome != delivery.SwitchAccepted {
		t.Fatalf("reconcile delivery %s err %v", env.Outcome, err)
	}
	if said[2] != said[1] {
		t.Fatal("reconcile minted a new command instead of resending the stored bytes")
	}
	if said[0] == said[1] {
		t.Fatal("admit reused the open envelope")
	}
}

func acceptCall(t *testing.T, r *receiveRig) {
	t.Helper()
	r.callee.receive(Event{Type: "ring", Packet: r.state.Dial, State: &r.state})
	calleeKey, err := circuit.Ephemeral()
	if err != nil {
		t.Fatal(err)
	}
	answer := circuit.Packet{Kind: "comlink.circuit", Call: r.state.ID, Epoch: r.state.Dial.Epoch, From: r.callee.Config.Credential.Number, To: r.caller.Config.Credential.Number, Type: "answer", Seq: 1, Previous: r.state.Head, Key: calleeKey.PublicKey().Bytes()}
	answer.Sign(r.callee.Config.Identity)
	r.caller.receive(Event{Type: "answer", Packet: answer})
	live := r.callee.calls[r.state.ID]
	next, err := circuit.Apply(live.State, answer)
	if err != nil {
		t.Fatal(err)
	}
	live.State = next
	live.Key, err = circuit.Key(calleeKey, r.state.Dial.Key, next)
	if err != nil {
		t.Fatal(err)
	}
}

func protocolID(t *testing.T, raw []byte) string {
	t.Helper()
	const prefix = "comlink-agreement-v1\n"
	var env struct {
		ProtocolID string `json:"protocol_id"`
	}
	if err := json.Unmarshal(raw[len(prefix):], &env); err != nil || env.ProtocolID == "" {
		t.Fatalf("envelope id: %v", err)
	}
	return env.ProtocolID
}
