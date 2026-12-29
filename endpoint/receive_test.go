package endpoint

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/WillBeebe/nexum/v3/circuit"
)

type receiveRig struct {
	caller, callee *Phone
	state          circuit.State
	callerEvents   []Event
	calleeEvents   []Event
}

func newReceiveRig(t *testing.T) *receiveRig {
	t.Helper()
	mother, err := circuit.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := mother.Public()
	if err != nil {
		t.Fatal(err)
	}
	r := &receiveRig{}
	makePhone := func(suffix string, events *[]Event) *Phone {
		identity, err := circuit.NewIdentity()
		if err != nil {
			t.Fatal(err)
		}
		public, err := identity.Public()
		if err != nil {
			t.Fatal(err)
		}
		credential, err := circuit.Mint(mother, "mother00"+strings.Repeat(suffix, 120), public)
		if err != nil {
			t.Fatal(err)
		}
		return &Phone{Config: Config{Identity: identity, Credential: credential, Roots: map[string]string{"mother00": base64.StdEncoding.EncodeToString(pub.Signing)}}, calls: map[string]*liveCall{}, done: make(chan struct{}), notify: func(event Event) { *events = append(*events, event) }}
	}
	r.caller = makePhone("a", &r.callerEvents)
	r.callee = makePhone("b", &r.calleeEvents)
	key, err := circuit.Ephemeral()
	if err != nil {
		t.Fatal(err)
	}
	p := circuit.Packet{Kind: "comlink.circuit", Call: circuit.RandomID(), Epoch: circuit.RandomID(), From: r.caller.Config.Credential.Number, To: r.callee.Config.Credential.Number, Type: "dial", Seq: 1, Key: key.PublicKey().Bytes()}
	p.Sign(r.caller.Config.Identity)
	r.state, err = circuit.Open(r.caller.Config.Credential, r.callee.Config.Credential, p)
	if err != nil {
		t.Fatal(err)
	}
	r.caller.calls[p.Call] = &liveCall{State: r.state, Private: key}
	return r
}

func (r *receiveRig) answer(t *testing.T) circuit.Packet {
	t.Helper()
	key, err := circuit.Ephemeral()
	if err != nil {
		t.Fatal(err)
	}
	p := circuit.Packet{Kind: "comlink.circuit", Call: r.state.ID, Epoch: r.state.Dial.Epoch, From: r.callee.Config.Credential.Number, To: r.caller.Config.Credential.Number, Type: "answer", Seq: 1, Previous: r.state.Head, Key: key.PublicKey().Bytes()}
	p.Sign(r.callee.Config.Identity)
	return p
}

func TestReceiveDiscardsUnsignedRingAndAnswerText(t *testing.T) {
	r := newReceiveRig(t)
	r.callee.receive(Event{Type: "ring", Packet: r.state.Dial, State: &r.state, Text: "unsigned relay instructions"})
	if len(r.calleeEvents) != 1 || r.calleeEvents[0].Type != "ring" || r.calleeEvents[0].Text != "" {
		t.Fatal("unsigned ring text reached the endpoint runtime")
	}
	r.caller.receive(Event{Type: "answer", Packet: r.answer(t), Text: "unsigned relay instructions"})
	if len(r.callerEvents) != 1 || r.callerEvents[0].Type != "answer" || r.callerEvents[0].Text != "" {
		t.Fatal("unsigned answer text reached the endpoint runtime")
	}
}

func TestReceiveRejectsMislabeledAuthenticatedPacket(t *testing.T) {
	for _, eventType := range []string{"say", "ring", "unknown"} {
		t.Run(eventType, func(t *testing.T) {
			r := newReceiveRig(t)
			// The answer packet is valid, but the relay's event type is not
			// covered by its signature. It must not invent a different event.
			r.caller.receive(Event{Type: eventType, Packet: r.answer(t), Text: "unsigned relay instructions"})
			for _, event := range r.callerEvents {
				if event.Type != "closed" || event.Text != "" {
					t.Fatal("relay label bypassed authenticated packet semantics")
				}
			}
		})
	}
}

func TestReceiveInvalidKnownCallNotifiesClosureAndDropsKey(t *testing.T) {
	r := newReceiveRig(t)
	live := r.caller.calls[r.state.ID]
	live.Key = []byte("temporary circuit key")
	key := live.Key
	p := r.answer(t)
	p.Signature[0] ^= 1
	r.caller.receive(Event{Type: "answer", Packet: p})
	if len(r.callerEvents) != 1 || r.callerEvents[0].Type != "closed" || r.callerEvents[0].Call != r.state.ID {
		t.Fatal("invalidated call left the runtime context alive")
	}
	if len(r.caller.calls) != 0 || live.Private != nil {
		t.Fatal("invalidated call retained its private key")
	}
	for _, b := range key {
		if b != 0 {
			t.Fatal("invalidated call did not clear its derived key")
		}
	}
}

func TestReceiveAfterDisconnectCannotResurrectCall(t *testing.T) {
	r := newReceiveRig(t)
	r.callee.disconnected()
	if len(r.calleeEvents) != 1 || r.calleeEvents[0].Type != "disconnected" {
		t.Fatal("missing local disconnect")
	}
	// A valid ring may already be buffered when remote Close starts. It must
	// not restore state or restart runtime work after local disconnection.
	r.callee.receive(Event{Type: "ring", Packet: r.state.Dial, State: &r.state})
	if len(r.callee.calls) != 0 {
		t.Fatal("late ring restored a disconnected call")
	}
	r.callee.receive(Event{Type: "closed", Call: r.state.ID})
	if len(r.calleeEvents) != 1 {
		t.Fatal("late packet notified runtime after disconnect")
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
