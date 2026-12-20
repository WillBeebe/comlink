package adapter

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"
)

var (
	testCall = strings.Repeat("a", 64)
	testPeer = strings.Repeat("b", 128)
	testSelf = strings.Repeat("c", 128)
)

type fakeSentTool struct {
	Name string
	Args map[string]any
}

type fakeLink struct {
	mu          sync.Mutex
	events      chan Event
	number      string
	onTerminal  func(Event)
	closed      bool
	sent        []fakeSentTool
	toolHandler func(name string, args map[string]any) (map[string]any, error)
	openErr     error
}

func newFakeLink() *fakeLink {
	return &fakeLink{
		events: make(chan Event, 256),
		number: testSelf,
	}
}

func (f *fakeLink) Open(context.Context) error { return f.openErr }

func (f *fakeLink) Register(context.Context) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.number == "" {
		f.number = testSelf
	}
	return f.number, nil
}

func (f *fakeLink) Number() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.number
}

func (f *fakeLink) Tool(_ context.Context, name string, args map[string]any) (map[string]any, error) {
	f.mu.Lock()
	f.sent = append(f.sent, fakeSentTool{Name: name, Args: args})
	h := f.toolHandler
	f.mu.Unlock()
	if h != nil {
		return h(name, args)
	}
	return map[string]any{"sent": true, "ok": true}, nil
}

func (f *fakeLink) Request(ctx context.Context, method string, params map[string]any) (map[string]any, error) {
	if method == "tools/call" {
		name, _ := params["name"].(string)
		args, _ := params["arguments"].(map[string]any)
		res, err := f.Tool(ctx, name, args)
		if err != nil {
			return nil, err
		}
		return map[string]any{"structuredContent": res}, nil
	}
	return map[string]any{}, nil
}

func (f *fakeLink) Events() <-chan Event { return f.events }

func (f *fakeLink) SetOnTerminal(fn func(Event)) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.onTerminal != nil {
		return false
	}
	f.onTerminal = fn
	return true
}

func (f *fakeLink) ClearOnTerminal() {
	f.mu.Lock()
	f.onTerminal = nil
	f.mu.Unlock()
}

func (f *fakeLink) Stop() {
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		return
	}
	f.closed = true
	cb := f.onTerminal
	f.mu.Unlock()
	if cb != nil {
		cb(Event{Type: "disconnected"})
	}
	select {
	case f.events <- Event{Type: "disconnected"}:
	default:
	}
}

func (f *fakeLink) Close() error {
	f.Stop()
	return nil
}

func (f *fakeLink) emit(ev Event) {
	f.mu.Lock()
	cb := f.onTerminal
	f.mu.Unlock()
	if IsTerminalEvent(ev.Type) && cb != nil {
		cb(ev)
	}
	f.events <- ev
}

func (f *fakeLink) getSent() []fakeSentTool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]fakeSentTool(nil), f.sent...)
}

func (f *fakeLink) isClosed() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.closed
}

func TestReaderEventsArriveBeforeToolResponse(t *testing.T) {
	c, err := NewComlink(ComlinkOptions{})
	if err != nil {
		t.Fatalf("NewComlink: %v", err)
	}
	if err := c.HandleEvent(map[string]any{"version": 1, "seq": 1, "type": "ring", "call": testCall, "from": testPeer}); err != nil {
		t.Fatalf("HandleEvent ring: %v", err)
	}
	ev := <-c.Events()
	if ev.Type != "ring" {
		t.Fatalf("got %q, want ring", ev.Type)
	}
	if err := c.HandleEvent(map[string]any{"version": 1, "seq": 1, "type": "say", "call": testCall, "text": "private"}); err == nil {
		t.Fatal("duplicate seq must fail")
	}
	if err := c.HandleEvent(map[string]any{"version": 1, "seq": 2, "type": "agreement", "call": testCall, "from": testPeer, "text": ""}); err != nil {
		t.Fatalf("HandleEvent agreement: %v", err)
	}
	if ev := <-c.Events(); ev.Type != "agreement" {
		t.Fatalf("got %q, want agreement", ev.Type)
	}
	if err := c.HandleEvent(map[string]any{"version": 1, "seq": 3, "type": "agreement", "call": testCall, "from": testPeer, "text": "not speech"}); err == nil {
		t.Fatal("agreement with plaintext must fail")
	}
	c.Stop()
}

func TestRingWakesCallbackAndHangupCancelsIt(t *testing.T) {
	link := newFakeLink()
	started := make(chan struct{})
	cancelled := make(chan struct{})

	agent, err := NewAgent(link, func(ctx context.Context, _ Event, _ []Event) ([]Action, error) {
		close(started)
		<-ctx.Done()
		close(cancelled)
		return nil, ctx.Err()
	}, AgentOptions{AllowedPeers: []string{testPeer}})
	if err != nil {
		t.Fatalf("NewAgent: %v", err)
	}

	done := make(chan error, 1)
	go func() { done <- agent.Run(context.Background()) }()

	link.emit(Event{Type: "ring", Call: testCall, Sender: testPeer})
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("callback did not start")
	}

	link.emit(Event{Type: "hangup", Call: testCall, Sender: testPeer})
	select {
	case <-cancelled:
	case <-time.After(2 * time.Second):
		t.Fatal("callback was not cancelled on hangup")
	}

	if agent.ActiveCalls() != 0 {
		t.Fatalf("active calls = %d, want 0", agent.ActiveCalls())
	}
	link.Stop()
	if err := <-done; err != nil {
		t.Fatalf("agent.Run error: %v", err)
	}
	if len(link.getSent()) != 0 {
		t.Fatalf("unexpected tools sent: %+v", link.getSent())
	}
}

func TestUnknownPeerNeverInvokesModel(t *testing.T) {
	link := newFakeLink()
	called := false
	agent, err := NewAgent(link, func(context.Context, Event, []Event) ([]Action, error) {
		called = true
		return nil, nil
	}, AgentOptions{AllowedPeers: []string{}})
	if err != nil {
		t.Fatalf("NewAgent: %v", err)
	}

	done := make(chan error, 1)
	go func() { done <- agent.Run(context.Background()) }()

	link.emit(Event{Type: "ring", Call: testCall, Sender: testPeer})
	deadline := time.Now().Add(2 * time.Second)
	for len(link.getSent()) == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	sent := link.getSent()
	if len(sent) == 0 || sent[0].Name != "reject" {
		t.Fatalf("expected reject, got %+v", sent)
	}
	if called {
		t.Fatal("unknown peer must never invoke model callback")
	}
	link.Stop()
	if err := <-done; err != nil {
		t.Fatalf("agent.Run: %v", err)
	}
}

func TestModelCannotInvokeUnrelatedTool(t *testing.T) {
	link := newFakeLink()
	agent, err := NewAgent(link, func(context.Context, Event, []Event) ([]Action, error) {
		return []Action{{Name: "shell", Text: "do something"}}, nil
	}, AgentOptions{AllowedPeers: []string{testPeer}})
	if err != nil {
		t.Fatalf("NewAgent: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- agent.Run(context.Background()) }()

	link.emit(Event{Type: "ring", Call: testCall, Sender: testPeer})
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected ComlinkError on unrelated action")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for agent failure")
	}
	if !link.isClosed() || len(link.getSent()) != 0 {
		t.Fatalf("closed=%v sent=%+v", link.isClosed(), link.getSent())
	}
}

func TestTerminalQueuedBeforeDispatchPreventsStaleCallback(t *testing.T) {
	link := newFakeLink()
	var mu sync.Mutex
	seen := 0
	agent, err := NewAgent(link, func(context.Context, Event, []Event) ([]Action, error) {
		mu.Lock()
		seen++
		mu.Unlock()
		return nil, nil
	}, AgentOptions{AllowedPeers: []string{testPeer}})
	if err != nil {
		t.Fatalf("NewAgent: %v", err)
	}
	// Queue ring and hangup BEFORE Run starts consuming so hangup marks call ended immediately.
	link.events <- Event{Type: "ring", Call: testCall, Sender: testPeer}
	link.events <- Event{Type: "hangup", Call: testCall, Sender: testPeer}
	// Mark ended synchronously as onTerminal would when hangup arrived at reader.
	agent.terminal(Event{Type: "hangup", Call: testCall, Sender: testPeer})

	done := make(chan error, 1)
	go func() { done <- agent.Run(context.Background()) }()
	time.Sleep(30 * time.Millisecond)
	link.Stop()
	if err := <-done; err != nil {
		t.Fatalf("agent.Run: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if seen != 0 {
		t.Fatalf("seen = %d, want 0", seen)
	}
}

func TestContextLimitFailsClosed(t *testing.T) {
	link := newFakeLink()
	agent, err := NewAgent(link, func(context.Context, Event, []Event) ([]Action, error) {
		return nil, nil
	}, AgentOptions{AllowedPeers: []string{testPeer}, MaxContextBytes: 1})
	if err != nil {
		t.Fatalf("NewAgent: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- agent.Run(context.Background()) }()

	link.emit(Event{Type: "ring", Call: testCall, Sender: testPeer})
	link.emit(Event{Type: "say", Call: testCall, Sender: testPeer, Text: "too long"})
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected ComlinkError on context limit")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for context limit failure")
	}
	if agent.ActiveCalls() != 0 {
		t.Fatalf("active calls = %d, want 0", agent.ActiveCalls())
	}
}
