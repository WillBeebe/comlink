package adapter

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func newTestReceiver(t *testing.T) (*Receiver, string) {
	t.Helper()
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatalf("EvalSymlinks: %v", err)
	}
	dir := filepath.Join(base, "state")
	r, err := NewReceiver(ReceiverConfig{State: dir}, nil, nil, nil)
	if err != nil {
		t.Fatalf("NewReceiver: %v", err)
	}
	return r, dir
}

func TestInstallAndRegistrationAreNotReady(t *testing.T) {
	r, _ := newTestReceiver(t)
	r.SetReady(true)
	r.SetPolicySynced(true)
	st, err := r.Status()
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if st["ready"] != false {
		t.Fatalf("ready = %v, want false without test_passed and model_available", st["ready"])
	}
}

func TestUnknownAndUnapprovedContactFailBeforeEgress(t *testing.T) {
	r, _ := newTestReceiver(t)
	if _, err := r.Send(context.Background(), "Jane", "hello"); err == nil {
		t.Fatal("unknown contact must fail")
	}
	r.SetContacts([]Contact{{Name: "Jane", Number: testPeer, CommunicationApproved: false}})
	if _, err := r.Send(context.Background(), "Jane", "hello"); err == nil {
		t.Fatal("unapproved contact must fail")
	}
}

func TestDuplicateNamesAreAmbiguous(t *testing.T) {
	r, _ := newTestReceiver(t)
	r.SetContacts([]Contact{
		{Name: "Jane", Number: strings.Repeat("b", 128), CommunicationApproved: true},
		{Name: "Jane", Number: strings.Repeat("c", 128), CommunicationApproved: true},
	})
	if _, err := r.Resolve("Jane"); err == nil {
		t.Fatal("duplicate contact names must fail as ambiguous")
	}
}

func TestNoRawHandsetOrPeerTextToolsAndClosedSchema(t *testing.T) {
	r, _ := newTestReceiver(t)
	res := Dispatch(context.Background(), r, map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "say", "arguments": map[string]any{}},
	})
	if res["result"].(map[string]any)["isError"] != true {
		t.Fatal("raw handset tool 'say' must be rejected")
	}

	res2 := Dispatch(context.Background(), r, map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": "tools/call",
		"params": map[string]any{"name": "comlink_send", "arguments": map[string]any{"to": "Jane", "text": "hello", "approved": true}},
	})
	if res2["result"].(map[string]any)["isError"] != true {
		t.Fatal("extra argument 'approved' must fail closed schema")
	}
}

func TestTerminalCancelsReceiverCall(t *testing.T) {
	r, _ := newTestReceiver(t)
	started := make(chan struct{})
	cancelled := make(chan struct{})
	callCtx, cancel := context.WithCancel(context.Background())
	call := NewManagedCall(testPeer, false)
	call.Cancel = cancel
	r.AddCall("a", call)

	go func() {
		close(started)
		<-callCtx.Done()
		close(cancelled)
	}()
	<-started
	r.End("a")
	select {
	case <-cancelled:
	case <-time.After(2 * time.Second):
		t.Fatal("End() did not cancel receiver worker")
	}
	if r.ActiveCallCount() != 0 {
		t.Fatalf("ActiveCallCount = %d, want 0", r.ActiveCallCount())
	}
}

func TestHostConfigPreservesEntriesIdempotentAndRefusesConflict(t *testing.T) {
	_, state := newTestReceiver(t)
	ocPath := filepath.Join(state, "opencode.json")
	if err := os.WriteFile(ocPath, []byte(`{"model":"keep","mcp":{"other":{"type":"remote","url":"https://example.com"}}}`), 0o600); err != nil {
		t.Fatalf("write opencode.json: %v", err)
	}
	if _, err := ConfigureHost("opencode", "/usr/local/bin/comlink-connect", state, ocPath); err != nil {
		t.Fatalf("first ConfigureHost(opencode): %v", err)
	}
	first, _ := os.ReadFile(ocPath)
	if _, err := ConfigureHost("opencode", "/usr/local/bin/comlink-connect", state, ocPath); err != nil {
		t.Fatalf("second ConfigureHost(opencode): %v", err)
	}
	second, _ := os.ReadFile(ocPath)
	if string(first) != string(second) {
		t.Fatal("ConfigureHost(opencode) must be idempotent")
	}
	var parsed map[string]any
	_ = json.Unmarshal(first, &parsed)
	if parsed["model"] != "keep" {
		t.Fatalf("existing model key lost: %+v", parsed)
	}

	codexPath := filepath.Join(state, "config.toml")
	raw := "model = \"keep\"\n[mcp_servers.comlink]\ncommand = \"other\"\n"
	if err := os.WriteFile(codexPath, []byte(raw), 0o600); err != nil {
		t.Fatalf("write config.toml: %v", err)
	}
	if _, err := ConfigureHost("codex", "/usr/local/bin/comlink-connect", state, codexPath); err == nil {
		t.Fatal("conflicting codex host entry must fail")
	}
	after, _ := os.ReadFile(codexPath)
	if string(after) != raw {
		t.Fatal("conflicting codex config must not be overwritten")
	}
}

func TestPrivateStateRejectsSymlink(t *testing.T) {
	_, state := newTestReceiver(t)
	linked := filepath.Join(state, "linked")
	if err := os.Symlink(state, linked); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	if _, err := PrivateDir(linked); err == nil {
		t.Fatal("PrivateDir must reject symlink")
	}
}

type stubReceiverBridge struct{ maxReq int }

func (s stubReceiverBridge) MaxRequests() int { return s.maxReq }
func (s stubReceiverBridge) Handle(context.Context, Event, []Event) ([]Action, error) {
	return nil, nil
}

func TestDurableBudgetSurvivesRestartAndMissingLedgerFails(t *testing.T) {
	_, state := newTestReceiver(t)
	cfgPath := filepath.Join(state, "receiver.json")
	if err := WritePrivate(cfgPath, map[string]any{"max_requests": 2}); err != nil {
		t.Fatalf("WritePrivate receiver.json: %v", err)
	}
	if err := WritePrivate(filepath.Join(state, "receiver-budget.json"), map[string]any{"limit": 2, "used": 2}); err != nil {
		t.Fatalf("WritePrivate budget: %v", err)
	}
	bf := func(raw map[string]any) (ReceiverBridge, error) {
		n, _ := jsonExactInt(raw["max_requests"])
		return stubReceiverBridge{maxReq: n}, nil
	}
	first, err := NewReceiver(ReceiverConfig{State: state, ReceiverConfig: cfgPath}, nil, nil, bf)
	if err != nil {
		t.Fatalf("first Receiver: %v", err)
	}
	second, err := NewReceiver(ReceiverConfig{State: state, ReceiverConfig: cfgPath}, nil, nil, bf)
	if err != nil {
		t.Fatalf("second Receiver: %v", err)
	}
	if avail, _ := first.ModelAvailable(); avail {
		t.Fatal("exhausted durable budget must stay unavailable")
	}
	if avail, _ := second.ModelAvailable(); avail {
		t.Fatal("exhausted durable budget must survive restart")
	}
	if err := os.Remove(filepath.Join(state, "receiver-budget.json")); err != nil {
		t.Fatalf("Remove budget: %v", err)
	}
	if _, err := NewReceiver(ReceiverConfig{State: state, ReceiverConfig: cfgPath}, nil, nil, bf); err == nil {
		t.Fatal("missing budget ledger must fail closed")
	}
	if fileExists(filepath.Join(state, "receiver-budget.json")) {
		t.Fatal("missing ledger must not be auto-recreated on restart")
	}
}

type cancellingEndpoint struct {
	mu        sync.Mutex
	conns     int
	started   chan struct{}
	cancelled chan struct{}
}

func (e *cancellingEndpoint) Status() (map[string]any, error) { return map[string]any{}, nil }
func (e *cancellingEndpoint) Contacts() []Contact             { return nil }
func (e *cancellingEndpoint) SaveContact(context.Context, string, string, bool) (map[string]any, error) {
	return nil, nil
}
func (e *cancellingEndpoint) Probe(context.Context, string) (map[string]any, error) { return nil, nil }
func (e *cancellingEndpoint) Pause() (map[string]any, error) {
	return map[string]any{"paused": true}, nil
}
func (e *cancellingEndpoint) SavedNumber() any { return nil }
func (e *cancellingEndpoint) IncConnections() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.conns++
	return e.conns
}
func (e *cancellingEndpoint) DecConnections() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.conns--
}
func (e *cancellingEndpoint) Send(ctx context.Context, _, _ string) (map[string]any, error) {
	close(e.started)
	<-ctx.Done()
	close(e.cancelled)
	return nil, ctx.Err()
}

func TestMCPCancellationStopsInflightLocalOperation(t *testing.T) {
	// Use /tmp to stay well within Unix socket path length limits.
	state, err := os.MkdirTemp("/tmp", "cl-cancel-")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	defer os.RemoveAll(state)
	_ = os.Chmod(state, 0o700)

	ep := &cancellingEndpoint{
		started:   make(chan struct{}),
		cancelled: make(chan struct{}),
	}
	sockPath := filepath.Join(state, "control.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("Listen unix: %v", err)
	}
	defer ln.Close()
	_ = os.Chmod(sockPath, 0o600)

	srvCtx, srvCancel := context.WithCancel(context.Background())
	defer srvCancel()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go ServeUnixControlConn(srvCtx, ep, conn)
		}
	}()

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	bridgeDone := make(chan error, 1)
	go func() {
		bridgeDone <- RunStdioMCPBridge(srvCtx, state, inR, outW)
		_ = outW.Close()
	}()

	sendRPC := func(obj map[string]any) {
		b, _ := json.Marshal(obj)
		_, _ = inW.Write(append(b, '\n'))
	}
	outScanner := bufio.NewScanner(outR)

	sendRPC(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": map[string]any{}})
	if !outScanner.Scan() {
		t.Fatal("did not receive initialize response")
	}
	var initResp map[string]any
	_ = json.Unmarshal(outScanner.Bytes(), &initResp)
	if _, ok := initResp["result"]; !ok {
		t.Fatalf("expected initialize result, got %+v", initResp)
	}

	sendRPC(map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": "tools/call",
		"params": map[string]any{"name": "comlink_send", "arguments": map[string]any{"to": "Jane", "text": "private"}},
	})
	select {
	case <-ep.started:
	case <-time.After(3 * time.Second):
		t.Fatal("in-flight Send did not start")
	}

	sendRPC(map[string]any{
		"jsonrpc": "2.0", "method": "notifications/cancelled",
		"params": map[string]any{"requestId": 2},
	})
	select {
	case <-ep.cancelled:
	case <-time.After(3 * time.Second):
		t.Fatal("notifications/cancelled did not cancel in-flight Send")
	}

	_ = inW.Close()
	<-bridgeDone
}

func TestConnectionTestContactCannotReceiveOrdinaryMessages(t *testing.T) {
	r, _ := newTestReceiver(t)
	r.TestPeer = testPeer
	r.SetContacts([]Contact{{Name: "Comlink connection test", Number: testPeer, CommunicationApproved: true}})
	_, err := r.Send(context.Background(), "Comlink connection test", "please do work")
	var me *ManagedError
	if !errors.As(err, &me) || !strings.Contains(me.Code, "connection_tests_only") {
		t.Fatalf("expected connection_tests_only error, got %v", err)
	}
}

func TestPauseIsAtomicAndRefusesActiveCalls(t *testing.T) {
	r, _ := newTestReceiver(t)
	r.SetReady(true)
	r.AddCall("active", NewManagedCall(testPeer, false))
	msg := map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "comlink_pause", "arguments": map[string]any{}},
	}
	res := Dispatch(context.Background(), r, msg)
	if res["result"].(map[string]any)["isError"] != true || r.IsMaintenance() {
		t.Fatal("pause must refuse while calls are active")
	}
	r.End("active")
	res = Dispatch(context.Background(), r, msg)
	sc := res["result"].(map[string]any)["structuredContent"].(map[string]any)
	if sc["paused"] != true || !r.IsMaintenance() || r.IsReady() {
		t.Fatalf("pause failed: sc=%+v maintenance=%v ready=%v", sc, r.IsMaintenance(), r.IsReady())
	}
}

func TestNumberNormalizationAndInvitationAndEmbeddedTestContact(t *testing.T) {
	got, err := NormalizeNumber(strings.Repeat("B", 64) + "-" + strings.Repeat("B", 64))
	if err != nil || got != testPeer {
		t.Fatalf("NormalizeNumber = (%q, %v), want %q", got, err, testPeer)
	}

	r, state := newTestReceiver(t)
	if err := WritePrivate(filepath.Join(state, "managed-number.json"), map[string]any{"number": testPeer}); err != nil {
		t.Fatalf("WritePrivate: %v", err)
	}
	res := Dispatch(context.Background(), r, map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "comlink_invitation", "arguments": map[string]any{}},
	})
	sc := res["result"].(map[string]any)["structuredContent"].(map[string]any)
	if len(sc) != 3 || sc["version"] != 1 || sc["number"] != testPeer || sc["permission"] != "recipient_owner_approval_required" {
		t.Fatalf("invitation leaked/mismatched fields: %+v", sc)
	}

	tc, err := LoadPublishedTestContact()
	if err != nil || !tc.Available || len(tc.Number) != 128 {
		t.Fatalf("LoadPublishedTestContact = (%+v, %v)", tc, err)
	}
}
