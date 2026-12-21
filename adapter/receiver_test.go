package adapter

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func awaitReceiver(t *testing.T, condition func() bool) {
	t.Helper()
	end := time.Now().Add(4 * time.Second)
	for !condition() {
		if time.Now().After(end) {
			t.Fatal("receiver condition timed out")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func newSocketTestReceiver(t *testing.T) (*Receiver, string) {
	t.Helper()
	// Keep socket paths below sun_path on Darwin and Linux even with
	// long CI checkout and test directory names.
	base, err := filepath.EvalSymlinks("/tmp")
	if err != nil {
		t.Fatal(err)
	}
	state, err := os.MkdirTemp(base, "cr-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(state) })
	r, err := NewReceiver(ReceiverConfig{State: state}, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return r, state
}

func runTestReceiver(t *testing.T, r *Receiver, links ...*fakeLink) func() {
	t.Helper()
	r.Config.Binary = "" // in-memory links have no exchange policy command
	r.LinkFactory = func() (HandsetLink, error) {
		if len(links) == 0 {
			return nil, errors.New("unexpected reconnect")
		}
		link := links[0]
		links = links[1:]
		return link, nil
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- r.Serve(ctx) }()
	stop := sync.OnceFunc(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("receiver failed: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Error("receiver did not shut down")
		}
	})
	t.Cleanup(stop)
	awaitReceiver(t, r.IsReady)
	return stop
}

func controlResult(t *testing.T, r *Receiver, tool string, args map[string]any) map[string]any {
	t.Helper()
	response, err := RequestUnixControl(t.Context(), r.State, map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": tool, "arguments": args},
	}, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	result, _ := response["result"].(map[string]any)
	value, _ := result["structuredContent"].(map[string]any)
	if value == nil || result["isError"] != false {
		t.Fatalf("control operation failed: %v", response)
	}
	return value
}

func TestReceiverCancelsAndChargesOnlyApprovedTurns(t *testing.T) {
	r, state := newSocketTestReceiver(t)
	r.Bridge = stubReceiverBridge{maxReq: 1}
	if err := WritePrivate(r.BudgetPath, map[string]int{"limit": 1, "used": 0}); err != nil {
		t.Fatal(err)
	}
	started, cancelled := make(chan struct{}), make(chan struct{})
	r.Handler = func(ctx context.Context, ev Event, history []Event) ([]Action, error) {
		if ev.Text != "turn" || len(history) != 1 {
			t.Error("unexpected model input")
		}
		close(started)
		<-ctx.Done()
		close(cancelled)
		return []Action{{Name: "say", Text: "stale reply"}}, nil
	}
	f := newFakeLink()
	rejected := make(chan struct{})
	unavailable := make(chan struct{})
	f.toolHandler = func(name string, args map[string]any) (map[string]any, error) {
		switch name {
		case "contacts_list":
			return map[string]any{"contacts": []Contact{{Name: "Jane", Number: testPeer, CommunicationApproved: true}}}, nil
		case "reject":
			close(rejected)
		case "say":
			if DecodeControl(args["text"].(string))["type"] != "receiver_unavailable" {
				t.Error("unexpected speech after cancellation")
			}
			close(unavailable)
		}
		return map[string]any{"ok": true, "sent": true}, nil
	}
	stop := runTestReceiver(t, r, f)
	if lock, err := LockReceiver(state); err == nil {
		lock.Close()
		t.Fatal("duplicate receiver admitted")
	}
	if st, err := os.Stat(filepath.Join(state, "control.sock")); err != nil || st.Mode().Perm() != 0600 {
		t.Fatal("unsafe socket")
	}
	if st := controlResult(t, r, "comlink_status", nil); st["ready"] != false || st["policy_synced"] != true {
		t.Fatalf("premature readiness: %v", st)
	}
	f.emit(Event{Type: "ring", Call: strings.Repeat("c", 64), Sender: testSelf})
	select {
	case <-rejected:
	case <-time.After(time.Second):
		t.Fatal("unapproved caller accepted")
	}
	f.emit(Event{Type: "ring", Call: testCall, Sender: testPeer})
	f.emit(Event{Type: "say", Call: testCall, Sender: testPeer, Text: "turn"})
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("handler did not start")
	}
	if b, err := r.Budget(); err != nil || b["used"] != 1 {
		t.Fatal("turn not reserved before handler")
	}
	f.emit(Event{Type: "hangup", Call: testCall, Sender: testPeer})
	select {
	case <-cancelled:
	case <-time.After(time.Second):
		t.Fatal("handler did not cancel")
	}
	next := strings.Repeat("d", 64)
	f.emit(Event{Type: "ring", Call: next, Sender: testPeer})
	f.emit(Event{Type: "say", Call: next, Sender: testPeer, Text: WireControl("message", randomHex16(), map[string]any{"text": "again"})})
	select {
	case <-unavailable:
	case <-time.After(time.Second):
		t.Fatal("exhausted turn not refused")
	}
	f.emit(Event{Type: "hangup", Call: next, Sender: testPeer})
	conn, err := net.Dial("unix", filepath.Join(state, "control.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("{")); err != nil {
		t.Fatal(err)
	}
	stop()
	if _, err := os.Lstat(filepath.Join(state, "control.sock")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("socket remains after stop")
	}
	if b, err := r.Budget(); err != nil || b["used"] != 1 {
		t.Fatal("cancelled turn refunded")
	}
}

func TestReceiverOutboundAndReturnProbe(t *testing.T) {
	r, _ := newSocketTestReceiver(t)
	testNumber := strings.Repeat("z", 128)
	r.TestPeer = testNumber
	r.Handler = func(context.Context, Event, []Event) ([]Action, error) {
		t.Error("probe invoked model")
		return nil, nil
	}
	f, next := newFakeLink(), newFakeLink()
	next.toolHandler = func(name string, args map[string]any) (map[string]any, error) {
		if name != "contacts_list" {
			t.Errorf("replayed %s on reconnect", name)
		}
		return map[string]any{"contacts": []Contact{}}, nil
	}
	callbackID, probeID := strings.Repeat("e", 64), strings.Repeat("f", 64)
	var probeNonce string
	f.toolHandler = func(name string, args map[string]any) (map[string]any, error) {
		switch name {
		case "contacts_list":
			return map[string]any{"contacts": []Contact{
				{Name: "Jane", Number: testPeer, CommunicationApproved: true},
				{Name: "Test", Number: testNumber, CommunicationApproved: true},
			}}, nil
		case "whois":
			return map[string]any{"online": true}, nil
		case "dial":
			peer := args["to"].(string)
			id := testCall
			if peer == testNumber {
				id = probeID
			}
			f.emit(Event{Type: "answer", Call: id, Sender: peer})
			return map[string]any{"outcome": "switch_accepted", "call": id}, nil
		case "say":
			item := DecodeControl(args["text"].(string))
			nonce, _ := item["nonce"].(string)
			switch item["type"] {
			case "message":
				f.emit(Event{Type: "say", Call: testCall, Sender: testNumber, Text: WireControl("receiver_unavailable", nonce, nil)})
				f.emit(Event{Type: "say", Call: testCall, Sender: testPeer, Text: "untrusted speech"})
				f.emit(Event{Type: "say", Call: testCall, Sender: testPeer, Text: WireControl("agent_handled", nonce, nil)})
			case "probe":
				probeNonce = nonce
				f.emit(Event{Type: "say", Call: probeID, Sender: testNumber, Text: WireControl("probe_ok", nonce, nil)})
			case "callback_ok":
				f.emit(Event{Type: "hangup", Call: callbackID, Sender: testNumber})
			default:
				t.Error("unexpected control payload")
			}
		case "hangup":
			if args["call"] == probeID {
				go func(nonce string) {
					for r.ActiveCallCount() > 0 && t.Context().Err() == nil {
						time.Sleep(time.Millisecond)
					}
					f.emit(Event{Type: "ring", Call: callbackID, Sender: testNumber})
					f.emit(Event{Type: "say", Call: callbackID, Sender: testNumber, Text: WireControl("callback", nonce, nil)})
				}(probeNonce)
			}
		}
		return map[string]any{"sent": true, "ok": true}, nil
	}
	stop := runTestReceiver(t, r, f, next)
	sent := controlResult(t, r, "comlink_send", map[string]any{"to": "Jane", "text": "outgoing"})
	raw, _ := json.Marshal(sent)
	if sent["status"] != "agent_handled" || strings.Contains(string(raw), "speech") || strings.Contains(string(raw), "outgoing") {
		t.Fatalf("wrong delivery metadata: %s", raw)
	}
	probe := controlResult(t, r, "comlink_test", map[string]any{"contact": "Test"})
	if probe["passed"] != true || probe["inference_requests"] != float64(0) {
		t.Fatalf("probe failed: %v", probe)
	}
	if got := controlResult(t, r, "comlink_status", nil); got["ready"] != true {
		t.Fatalf("not ready: %v", got)
	}
	f.Stop()
	awaitReceiver(t, func() bool { return r.IsReady() && len(r.Contacts()) == 0 })
	if got := controlResult(t, r, "comlink_status", nil); got["ready"] != false || got["connection_test_passed"] != false {
		t.Fatal("stale probe survived reconnect")
	}
	// A pause drops the handset but retains a responsive control socket.
	controlResult(t, r, "comlink_pause", nil)
	awaitReceiver(t, func() bool { next.mu.Lock(); defer next.mu.Unlock(); return next.closed })
	paused := controlResult(t, r, "comlink_status", nil)
	if paused["connected"] != false || paused["state"] != "paused" {
		t.Fatal("pause failed")
	}
	stop()
}

func TestReceiverPolicyPreservesExplicitBlocks(t *testing.T) {
	r, dir := newTestReceiver(t)
	r.Config.Binary = filepath.Join(dir, "handset-stub")
	body := "#!/bin/sh\ncase \"$1\" in\npolicy-show) echo '{\"incoming\":true,\"allow_unknown\":true,\"allowed\":[],\"blocked\":[\"" + testSelf + "\"]}' ;;\npolicy) exit 0 ;;\n*) exit 1 ;;\nesac\n"
	if err := os.WriteFile(r.Config.Binary, []byte(body), 0700); err != nil {
		t.Fatal(err)
	}
	r.SetContacts([]Contact{{Name: "Jane", Number: testPeer, CommunicationApproved: true}})
	if changed, err := r.syncPolicy(t.Context()); err != nil || !changed {
		t.Fatalf("sync result: %v %v", changed, err)
	}
	p, err := ReadPrivate(filepath.Join(dir, "managed-policy.json"))
	if err != nil || p["allow_unknown"] != false || p["allowed"].([]any)[0] != testPeer || p["blocked"].([]any)[0] != testSelf {
		t.Fatalf("lost policy: %v %v", p, err)
	}
	r.SetContacts([]Contact{{Name: "Blocked", Number: testSelf, CommunicationApproved: true}})
	if _, err := r.syncPolicy(t.Context()); err == nil {
		t.Fatal("approval silently removed block")
	}
}

func TestReceiverWithdrawsBeforeAdmittingAnotherCall(t *testing.T) {
	r, _ := newSocketTestReceiver(t)
	f := newFakeLink()
	approved := true
	rejected := make(chan struct{})
	f.toolHandler = func(name string, args map[string]any) (map[string]any, error) {
		switch name {
		case "contacts_list":
			return map[string]any{"contacts": []Contact{{Name: "Jane", Number: testPeer, CommunicationApproved: approved}}}, nil
		case "contacts_save":
			approved, _ = args["communication_approved"].(bool)
			return map[string]any{"saved": true}, nil
		case "reject":
			close(rejected)
		default:
			t.Errorf("unexpected egress: %s", name)
		}
		return map[string]any{"ok": true}, nil
	}
	stop := runTestReceiver(t, r, f)
	got := controlResult(t, r, "comlink_add_contact", map[string]any{"name": "Jane", "number": testPeer, "approved": false})
	if got["saved"] != true || got["policy_synced"] != true {
		t.Fatalf("save: %v", got)
	}
	if _, err := r.Resolve("Jane"); err == nil {
		t.Fatal("withdrawn contact still approved")
	}
	f.emit(Event{Type: "ring", Call: testCall, Sender: testPeer})
	select {
	case <-rejected:
	case <-time.After(time.Second):
		t.Fatal("did not reject withdrawn contact")
	}
	stop()
}

func TestReceiverIncompatiblePrivateState(t *testing.T) {
	r, dir := newTestReceiver(t)
	bad := filepath.Join(dir, "data")
	for _, text := range []string{"null", "{} {}", strings.Repeat(" ", MaxManagedFrame+1)} {
		if err := os.WriteFile(bad, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadPrivate(bad); err == nil {
			t.Fatal("invalid private JSON accepted")
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "control.sock"), []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := r.Serve(t.Context()); err == nil || err.Error() != "unsafe_control_socket" {
		t.Fatalf("unsafe listen result: %v", err)
	}
	if raw, _ := os.ReadFile(filepath.Join(dir, "control.sock")); string(raw) != "keep" {
		t.Fatal("replaced unrelated control path")
	}
	if err := WritePrivate(filepath.Join(dir, "managed-number.json"), map[string]string{"number": testPeer}); err != nil {
		t.Fatal(err)
	}
	if err := r.session(t.Context(), newFakeLink()); err == nil || err.Error() != "managed_identity_changed" {
		t.Fatalf("changed identity accepted: %v", err)
	}
}

func TestReceiverRefusesNewEnrollmentAfterProfileLoss(t *testing.T) {
	r, state := newTestReceiver(t)
	if err := WritePrivate(filepath.Join(state, "managed-number.json"), map[string]string{"number": testSelf}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.LinkFactory(); err == nil {
		t.Fatal("missing handset could enroll a new identity")
	}
	for _, number := range []string{testPeer, testSelf} {
		if err := WritePrivate(filepath.Join(state, "handset.json"), map[string]any{"credential": map[string]string{"number": number}}); err != nil {
			t.Fatal(err)
		}
		err := verifyManagedIdentity(state)
		if (err == nil) != (number == testSelf) {
			t.Fatalf("saved identity check failed: %v", err)
		}
	}
}
