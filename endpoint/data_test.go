package endpoint

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/WillBeebe/comlink/delivery"
	"github.com/WillBeebe/nexum/v3/circuit"
	"github.com/WillBeebe/nexum/v3/nex"
)

func sendSealed(t *testing.T, r *receiveRig, kind string, plain []byte) {
	t.Helper()
	from := r.caller.calls[r.state.ID]
	packet := circuit.Packet{
		Kind:     "comlink.circuit",
		Call:     r.state.ID,
		Epoch:    r.state.Dial.Epoch,
		From:     r.caller.Config.Credential.Number,
		To:       r.callee.Config.Credential.Number,
		Type:     kind,
		Seq:      from.State.Sequences[r.caller.Config.Credential.Number] + 1,
		Previous: from.State.Head,
	}
	if err := circuit.Seal(from.Key, plain, &packet, r.caller.Config.Identity); err != nil {
		t.Fatal(err)
	}
	next, err := circuit.Apply(from.State, packet)
	if err != nil {
		t.Fatal(err)
	}
	from.State = next
	r.callee.receive(Event{Type: kind, Packet: packet, Text: "relay must not supply this"})
}

func TestReceiveNonEnvelopeAgreePacketIsDropped(t *testing.T) {
	r := newReceiveRig(t)
	acceptCall(t, r)
	before := len(r.calleeEvents)
	sendSealed(t, r, "agree", []byte("not an agreement envelope"))
	if len(r.calleeEvents) != before {
		t.Fatalf("non-envelope agree packet emitted unexpected event: %+v", r.calleeEvents[before:])
	}
	if got := r.callee.DroppedDataCount(); got != 1 {
		t.Fatalf("DroppedDataCount = %d, want 1", got)
	}
	if len(r.callee.calls) != 1 {
		t.Fatalf("unknown agree packet closed the call (calls=%d)", len(r.callee.calls))
	}
}

func TestHandleDataRunsOutsideMutexAndClearsPayload(t *testing.T) {
	r := newReceiveRig(t)
	acceptCall(t, r)

	secret := []byte("demo-v1\nsensitive-secret-payload")
	var captured []byte
	var gotCall string
	var gotSender nex.Public
	var gotCopy []byte
	r.callee.HandleData("demo-v1\n", func(call string, sender nex.Public, payload []byte) (string, error) {
		if !r.callee.mu.TryLock() {
			t.Error("HandleData handler invoked while Phone.mu was held")
		} else {
			r.callee.mu.Unlock()
		}
		if _, _, err := r.callee.AcceptedPeer(call); err != nil {
			t.Errorf("re-entrant AcceptedPeer failed: %v", err)
		}
		// Re-entrant HandleData must not deadlock either.
		r.callee.HandleData("other-v1\n", func(string, nex.Public, []byte) (string, error) { return "", nil })
		gotCall = call
		gotSender = sender
		gotCopy = bytes.Clone(payload)
		captured = payload
		return "demo", nil
	})

	sendSealed(t, r, "agree", secret)
	if gotCall != r.state.ID || gotSender.ID() != r.caller.Config.Credential.Owner.ID() {
		t.Fatalf("unexpected call/sender: call=%q sender=%q", gotCall, gotSender.ID())
	}
	if !bytes.Equal(gotCopy, secret) {
		t.Fatalf("handler received %q, want %q", gotCopy, secret)
	}
	if len(captured) != len(secret) {
		t.Fatalf("captured len = %d, want %d", len(captured), len(secret))
	}
	for i, b := range captured {
		if b != 0 {
			t.Fatalf("payload byte %d not cleared after handler return: 0x%02x", i, b)
		}
	}
	ev := r.calleeEvents[len(r.calleeEvents)-1]
	if ev.Type != "demo" || ev.Text != "" {
		t.Fatalf("unexpected event: %+v", ev)
	}
	if got := r.callee.DroppedDataCount(); got != 0 {
		t.Fatalf("DroppedDataCount = %d, want 0", got)
	}

	// Verify clear(payload) even if a handler panics.
	var panicBuf []byte
	r.callee.HandleData("panic-v1\n", func(_ string, _ nex.Public, payload []byte) (string, error) {
		panicBuf = payload
		panic("boom")
	})
	func() {
		defer func() { _ = recover() }()
		sendSealed(t, r, "agree", []byte("panic-v1\nsecret-before-panic"))
	}()
	if len(panicBuf) == 0 {
		t.Fatal("panic handler did not run")
	}
	for i, b := range panicBuf {
		if b != 0 {
			t.Fatalf("payload byte %d not cleared after handler panic: 0x%02x", i, b)
		}
	}
}

func TestHandleDataLegacySayPrecedenceAndDroppedCounts(t *testing.T) {
	r := newReceiveRig(t)
	acceptCall(t, r)

	// Empty prefix is ignored so speech cannot be hijacked.
	r.callee.HandleData("", func(string, nex.Public, []byte) (string, error) {
		t.Error("empty prefix handler must never fire")
		return "bad", nil
	})
	sendSealed(t, r, "say", []byte("plain speech"))
	if ev := r.calleeEvents[len(r.calleeEvents)-1]; ev.Type != "say" || ev.Text != "plain speech" {
		t.Fatalf("plain speech broken: %+v", ev)
	}

	// Longest prefix wins, independent of registration order.
	r.callee.HandleData("proto-", func(string, nex.Public, []byte) (string, error) {
		return "short", nil
	})
	r.callee.HandleData("proto-v2\n", func(string, nex.Public, []byte) (string, error) {
		return "long", nil
	})
	sendSealed(t, r, "say", []byte("proto-v2\nlegacy-body"))
	if ev := r.calleeEvents[len(r.calleeEvents)-1]; ev.Type != "long" || ev.Text != "" {
		t.Fatalf("legacy say longest-prefix event = %+v, want long with empty text", ev)
	}
	// Unregistering longest falls back to shorter prefix.
	r.callee.HandleData("proto-v2\n", nil)
	sendSealed(t, r, "agree", []byte("proto-v2\nbody"))
	if ev := r.calleeEvents[len(r.calleeEvents)-1]; ev.Type != "short" || ev.Text != "" {
		t.Fatalf("fallback event = %+v, want short", ev)
	}

	// Silent handler ("", nil) consumes without event or dropped count.
	r.callee.HandleData("silent\n", func(string, nex.Public, []byte) (string, error) {
		return "", nil
	})
	beforeEv := len(r.calleeEvents)
	sendSealed(t, r, "agree", []byte("silent\nok"))
	if len(r.calleeEvents) != beforeEv || r.callee.DroppedDataCount() != 0 {
		t.Fatalf("silent handler emitted or dropped: evDelta=%d dropped=%d", len(r.calleeEvents)-beforeEv, r.callee.DroppedDataCount())
	}

	// Rejecting handler suppresses event, increments DroppedDataCount, keeps call open.
	r.callee.HandleData("bad\n", func(string, nex.Public, []byte) (string, error) {
		return "", errors.New("rejected")
	})
	sendSealed(t, r, "agree", []byte("bad\npayload"))
	if len(r.calleeEvents) != beforeEv || r.callee.DroppedDataCount() != 1 || len(r.callee.calls) != 1 {
		t.Fatalf("rejected handler: evDelta=%d dropped=%d calls=%d", len(r.calleeEvents)-beforeEv, r.callee.DroppedDataCount(), len(r.callee.calls))
	}

	// Malformed chunk increments DroppedDataCount without closing call.
	sendSealed(t, r, "agree", []byte(ChunkMagic+"{not-json"))
	if r.callee.DroppedDataCount() != 2 || len(r.callee.calls) != 1 {
		t.Fatalf("malformed chunk: dropped=%d calls=%d", r.callee.DroppedDataCount(), len(r.callee.calls))
	}

	// Valid intermediate chunk does not increment DroppedDataCount; unmatched
	// final reassembled payload increments it by 1.
	bigUnknown := append([]byte("unknown-prefix\n"), bytes.Repeat([]byte("z"), SinglePacketMaxBytes+100)...)
	frames, err := SplitForWire(bigUnknown)
	if err != nil || len(frames) < 2 {
		t.Fatalf("SplitForWire: len=%d err=%v", len(frames), err)
	}
	sendSealed(t, r, "agree", frames[0])
	if r.callee.DroppedDataCount() != 2 {
		t.Fatalf("intermediate chunk incremented dropped count to %d", r.callee.DroppedDataCount())
	}
	for _, f := range frames[1:] {
		sendSealed(t, r, "agree", f)
	}
	if r.callee.DroppedDataCount() != 3 || len(r.calleeEvents) != beforeEv || len(r.callee.calls) != 1 {
		t.Fatalf("unmatched chunked payload: dropped=%d evDelta=%d calls=%d", r.callee.DroppedDataCount(), len(r.calleeEvents)-beforeEv, len(r.callee.calls))
	}
}

func TestAcceptedPeerAndSendDataBounds(t *testing.T) {
	r := newReceiveRig(t)
	if _, _, err := r.caller.AcceptedPeer(r.state.ID); err == nil {
		t.Fatal("AcceptedPeer succeeded before answer")
	}
	acceptCall(t, r)
	pub, num, err := r.caller.AcceptedPeer(r.state.ID)
	if err != nil || pub.ID() != r.callee.Config.Credential.Owner.ID() || num != r.callee.Config.Credential.Number {
		t.Fatalf("AcceptedPeer = (%s, %s, %v)", pub.ID(), num, err)
	}

	if env, err := r.caller.SendData(context.Background(), r.state.ID, nil); err == nil || env.Outcome != delivery.NotSubmitted {
		t.Fatalf("SendData(nil) = (%+v, %v)", env, err)
	}
	if env, err := r.caller.SendData(context.Background(), r.state.ID, make([]byte, MaxChunkedAgreementBytes+1)); err == nil || env.Outcome != delivery.NotSubmitted {
		t.Fatalf("SendData(>2MiB) = (%+v, %v)", env, err)
	}
}
