package endpoint

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/WillBeebe/comlink/events"
	"github.com/WillBeebe/nexum/v3/nex"
)

func isHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < 64; i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func TestCodifiableObserverLifecycleAndNoLeakage(t *testing.T) {
	// Test reject path on a rig without a notify callback.
	rejRig := newReceiveRig(t)
	rejRig.caller.notify = nil
	var rejObs []events.Record
	rejRig.caller.SetCodifiableObserver(func(rec events.Record) {
		if !rejRig.caller.mu.TryLock() {
			t.Error("observer invoked while Phone.mu was held")
		} else {
			rejRig.caller.mu.Unlock()
		}
		rejObs = append(rejObs, rec)
	})
	rejRig.callee.receive(Event{Type: "ring", Packet: rejRig.state.Dial, State: &rejRig.state})
	rejPkt := rejRig.answer(t)
	rejPkt.Type = "reject"
	rejPkt.Key = nil
	rejPkt.Sign(rejRig.callee.Config.Identity)
	rejRig.caller.receive(Event{Type: "reject", Packet: rejPkt})
	if len(rejObs) != 1 || rejObs[0].Kind != "lifecycle" || rejObs[0].Action != "reject" {
		t.Fatalf("reject observer records = %+v, want single lifecycle/reject", rejObs)
	}
	if rejObs[0].SubjectDigest != sha256Hex(rejRig.state.ID) {
		t.Fatalf("reject SubjectDigest = %q, want %q", rejObs[0].SubjectDigest, sha256Hex(rejRig.state.ID))
	}

	// Capture caller and callee records across a full receive lifecycle.
	var mu sync.Mutex
	var callerRecs, calleeRecs []events.Record
	r2 := newReceiveRig(t)
	recordFor := func(p *Phone, dst *[]events.Record) {
		p.SetCodifiableObserver(func(rec events.Record) {
			if !p.mu.TryLock() {
				t.Error("observer invoked while Phone.mu was held")
			} else {
				p.mu.Unlock()
			}
			mu.Lock()
			*dst = append(*dst, rec)
			mu.Unlock()
		})
	}
	recordFor(r2.caller, &callerRecs)
	recordFor(r2.callee, &calleeRecs)

	acceptCall(t, r2)
	keyCopy := bytes.Clone(r2.callee.calls[r2.state.ID].Key)
	keyHex := hex.EncodeToString(keyCopy)
	keyB64 := base64.StdEncoding.EncodeToString(keyCopy)
	secretSpeech := "TOP-SECRET-SPEECH-PHRASE-987654"
	sendSealed(t, r2, "say", []byte(secretSpeech))
	// Unmatched agree payload triggers data_dropped (tracked under p.mu, emitted off-lock).
	sendSealed(t, r2, "agree", []byte("unmatched-prefix\n"+secretSpeech))
	// Hangup closes the call.
	from := r2.caller.calls[r2.state.ID]
	hangup := r2.answer(t)
	hangup.From = r2.caller.Config.Credential.Number
	hangup.To = r2.callee.Config.Credential.Number
	hangup.Type = "hangup"
	hangup.Key = nil
	hangup.Seq = from.State.Sequences[r2.caller.Config.Credential.Number] + 1
	hangup.Previous = from.State.Head
	hangup.Sign(r2.caller.Config.Identity)
	r2.callee.receive(Event{Type: "hangup", Packet: hangup})
	r2.caller.disconnected()

	wantCallDigest := sha256Hex(r2.state.ID)
	checkNoLeak := func(label string, recs []events.Record) {
		t.Helper()
		for _, rec := range recs {
			if err := rec.Validate(); err != nil {
				t.Fatalf("%s invalid record %+v: %v", label, rec, err)
			}
			if rec.Component != "comlink" || rec.CodifyTarget != "protocol_policy" || rec.ObservedAtUnixMs <= 0 {
				t.Fatalf("%s unexpected metadata: %+v", label, rec)
			}
			if rec.Action == "disconnected" {
				if rec.SubjectDigest != "" {
					t.Fatalf("%s disconnected had non-empty SubjectDigest %q", label, rec.SubjectDigest)
				}
			} else {
				if !isHex64(rec.SubjectDigest) || rec.SubjectDigest != wantCallDigest {
					t.Fatalf("%s SubjectDigest = %q, want 64-hex %q", label, rec.SubjectDigest, wantCallDigest)
				}
			}
			raw, err := json.Marshal(rec)
			if err != nil {
				t.Fatal(err)
			}
			s := string(raw)
			for _, forbidden := range []string{secretSpeech, r2.state.ID, keyHex, keyB64} {
				if forbidden != "" && strings.Contains(s, forbidden) {
					t.Fatalf("%s leaked forbidden value in %s", label, s)
				}
			}
		}
	}
	checkNoLeak("caller", callerRecs)
	checkNoLeak("callee", calleeRecs)

	actions := func(recs []events.Record) []string {
		out := make([]string, len(recs))
		for i, rec := range recs {
			out[i] = rec.Kind + ":" + rec.Action
		}
		return out
	}
	wantCaller := []string{"lifecycle:answer", "lifecycle:closed", "lifecycle:disconnected"}
	if !reflect.DeepEqual(actions(callerRecs), wantCaller) {
		t.Fatalf("caller actions = %v, want %v", actions(callerRecs), wantCaller)
	}
	wantCallee := []string{"lifecycle:ring", "data:say", "data:data_dropped", "lifecycle:hangup"}
	if !reflect.DeepEqual(actions(calleeRecs), wantCallee) {
		t.Fatalf("callee actions = %v, want %v", actions(calleeRecs), wantCallee)
	}
	if calleeRecs[2].Outcome != "dropped" || calleeRecs[2].Attrs["reason"] != "unmatched" {
		t.Fatalf("unexpected data_dropped record: %+v", calleeRecs[2])
	}

	// Clearing observer stops further delivery.
	before := len(calleeRecs)
	r2.callee.SetCodifiableObserver(nil)
	r2.callee.disconnected()
	if len(calleeRecs) != before {
		t.Fatalf("cleared observer still received %d records", len(calleeRecs)-before)
	}
}

func TestCodifiableEventsLocalPairSendHandleAndRejectSpoofTamper(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	a, b, _ := localPairFixture(t)

	type delivered struct {
		call   string
		sender nex.Public
		env    events.Envelope
	}
	calleeNotify := make(chan Event, 32)
	callerNotify := make(chan Event, 32)
	calleeObs := make(chan events.Record, 32)
	received := make(chan delivered, 8)

	pa, err := ConnectWithOptions(ctx, a, "invalid://no-network", "", "", func(e Event) { callerNotify <- e }, ConnectOptions{MaxCalls: 2})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pa.Close)

	pb, err := ConnectWithOptions(ctx, b, "invalid://no-network", "", "", func(e Event) { calleeNotify <- e }, ConnectOptions{
		MaxCalls: 2,
		ObserveCodifiable: func(rec events.Record) {
			calleeObs <- rec
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pb.Close)

	pb.HandleCodifiableEvents(func(call string, sender nex.Public, env events.Envelope) {
		received <- delivered{call: call, sender: sender, env: env}
	})

	call, err := pa.Dial(ctx, b.Credential.Number)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case ev := <-calleeNotify:
		if ev.Type != "ring" || ev.Call != call {
			t.Fatalf("unexpected callee event: %+v", ev)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if err := pb.Act(ctx, call, "answer", ""); err != nil {
		t.Fatal(err)
	}
	select {
	case ev := <-callerNotify:
		if ev.Type != "answer" || ev.Call != call {
			t.Fatalf("unexpected caller event: %+v", ev)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}

	// Valid send & receive.
	rec := events.Record{
		Component:        "comlink",
		Kind:             "policy",
		Action:           "proposal",
		Outcome:          "ok",
		CodifyTarget:     "protocol_policy",
		SubjectDigest:    sha256Hex(call),
		PrevDigest:       events.GenesisPrev,
		Seq:              1,
		ObservedAtUnixMs: 1700000001000,
		Attrs:            map[string]string{"transport": "local"},
		Metrics:          map[string]int64{"hops": 1},
	}
	sentEnv, err := pa.SendCodifiableEvent(ctx, call, pa.Config.Identity, rec)
	if err != nil {
		t.Fatalf("SendCodifiableEvent: %v", err)
	}
	select {
	case got := <-received:
		if got.call != call {
			t.Fatalf("call = %q, want %q", got.call, call)
		}
		if got.sender.ID() != pa.Config.Credential.Owner.ID() {
			t.Fatalf("sender ID mismatch: got %q, want %q", got.sender.ID(), pa.Config.Credential.Owner.ID())
		}
		if !reflect.DeepEqual(got.env, sentEnv) {
			t.Fatalf("envelope mismatch:\ngot:  %+v\nwant: %+v", got.env, sentEnv)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for valid codifiable event")
	}
	if pb.DroppedDataCount() != 0 {
		t.Fatalf("DroppedDataCount = %d after valid event, want 0", pb.DroppedDataCount())
	}

	// Spoofed author: validly signed by a different identity than the circuit peer.
	impostor, err := nex.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pa.SendCodifiableEvent(ctx, call, impostor, rec); err != nil {
		t.Fatalf("SendCodifiableEvent (spoofed): %v", err)
	}

	// Tampered payload: valid wire modified before SendData.
	wire, err := events.MarshalWire(sentEnv)
	if err != nil {
		t.Fatal(err)
	}
	tampered := bytes.Replace(wire, []byte(`"proposal"`), []byte(`"tampered"`), 1)
	if bytes.Equal(tampered, wire) {
		t.Fatal("failed to tamper wire bytes")
	}
	if _, err := pa.SendData(ctx, call, tampered); err != nil {
		t.Fatalf("SendData (tampered): %v", err)
	}

	// Unknown JSON field injected into wire payload.
	withExtra := bytes.Replace(wire, []byte(`"schema":`), []byte(`"bogus":true,"schema":`), 1)
	if _, err := pa.SendData(ctx, call, withExtra); err != nil {
		t.Fatalf("SendData (unknown field): %v", err)
	}

	// Send a second valid event to synchronize and prove the call stayed open
	// while the 3 invalid envelopes above were dropped without reaching received.
	prevDigest, err := sentEnv.Digest()
	if err != nil {
		t.Fatal(err)
	}
	rec2 := rec
	rec2.Seq = 2
	rec2.PrevDigest = prevDigest
	sentEnv2, err := pa.SendCodifiableEvent(ctx, call, pa.Config.Identity, rec2)
	if err != nil {
		t.Fatalf("SendCodifiableEvent (second): %v", err)
	}
	select {
	case got := <-received:
		if !reflect.DeepEqual(got.env, sentEnv2) {
			t.Fatalf("second envelope mismatch:\ngot:  %+v\nwant: %+v", got.env, sentEnv2)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for second valid codifiable event")
	}
	if pb.DroppedDataCount() != 3 {
		t.Fatalf("DroppedDataCount = %d, want 3 (spoof + tamper + unknown field)", pb.DroppedDataCount())
	}

	// Verify calleeNotify stayed silent for codifiable events.
	select {
	case ev := <-calleeNotify:
		t.Fatalf("unexpected notify event for codifiable payload: %+v", ev)
	default:
	}

	// Verify ObserveCodifiable saw ring and 3 handler_rejected data_dropped records.
	wantObs := []string{"ring", "data_dropped", "data_dropped", "data_dropped"}
	for i, want := range wantObs {
		select {
		case obs := <-calleeObs:
			if obs.Action != want {
				t.Fatalf("calleeObs[%d] = %q, want %q", i, obs.Action, want)
			}
			if want == "data_dropped" && obs.Attrs["reason"] != "handler_rejected" {
				t.Fatalf("calleeObs[%d].Attrs = %+v, want reason=handler_rejected", i, obs.Attrs)
			}
		case <-ctx.Done():
			t.Fatalf("timed out waiting for calleeObs[%d] (%s)", i, want)
		}
	}

	// Unregistering handler causes subsequent codifiable event to drop.
	pb.HandleCodifiableEvents(nil)
	if _, err := pa.SendCodifiableEvent(ctx, call, pa.Config.Identity, rec2); err != nil {
		t.Fatalf("SendCodifiableEvent (after unregister): %v", err)
	}
	select {
	case obs := <-calleeObs:
		if obs.Action != "data_dropped" || obs.Attrs["reason"] != "unmatched" {
			t.Fatalf("after unregister obs = %+v, want unmatched data_dropped", obs)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	select {
	case got := <-received:
		t.Fatalf("unregistered handler still received %+v", got)
	default:
	}

	// Invalid record fails before sending.
	if _, err := pa.SendCodifiableEvent(ctx, call, pa.Config.Identity, events.Record{}); err == nil {
		t.Fatal("SendCodifiableEvent accepted invalid record")
	}
	// Unknown call fails cleanly.
	if _, err := pa.SendCodifiableEvent(ctx, "no-such-call", pa.Config.Identity, rec); err == nil {
		t.Fatal("SendCodifiableEvent accepted unknown call")
	}
}
