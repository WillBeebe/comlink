package endpoint

import (
	"context"
	"strings"
	"testing"

	"github.com/WillBeebe/nexum/v3/circuit"
)

func TestActSubmissionStaleCall(t *testing.T) {
	for name, next := range map[string]*liveCall{"removed": nil, "replaced": {}} {
		t.Run(name, func(t *testing.T) {
			old := &liveCall{}
			p := &Phone{calls: map[string]*liveCall{"id": old}, done: make(chan struct{})}
			// The caller has captured old. Pin its lock until the mapping changes.
			old.opMu.Lock()
			result := make(chan error, 1)
			go func() { _, err := p.actOnCall(context.Background(), "id", "hangup", "", old); result <- err }()
			p.mu.Lock()
			delete(p.calls, "id")
			if next != nil {
				p.calls["id"] = next
			}
			p.mu.Unlock()
			old.opMu.Unlock()
			if err := <-result; err == nil || !strings.Contains(err.Error(), "closed or unknown circuit") {
				t.Fatalf("stale operation: %v", err)
			}
			if !old.opMu.TryLock() {
				t.Fatal("original lock leaked")
			}
			old.opMu.Unlock()
			p.forget("id", old)
			if p.calls["id"] != next {
				t.Fatal("stale cleanup removed replacement")
			}
		})
	}
}

func TestReserveDialPreservesLiveCall(t *testing.T) {
	p := &Phone{calls: map[string]*liveCall{}, done: make(chan struct{}), maxCalls: 2}
	first := &liveCall{}
	if err := p.reserveDial("id", first); err != nil {
		t.Fatal(err)
	}
	if err := p.reserveDial("id", &liveCall{}); err == nil {
		t.Fatal("duplicate outgoing ID accepted")
	}
	p.receive(Event{Type: "ring", Packet: circuit.Packet{Call: "id", Type: "dial"}})
	if p.calls["id"] != first {
		t.Fatal("duplicate ring displaced live call")
	}
	if err := p.reserveDial("other", &liveCall{}); err != nil {
		t.Fatal(err)
	}
	if err := p.reserveDial("third", &liveCall{}); err == nil {
		t.Fatal("capacity exceeded")
	}
	p.markDisconnected()
	if err := p.reserveDial("late", &liveCall{}); err == nil || len(p.calls) != 0 {
		t.Fatalf("late dial after disconnect: %v, %d calls", err, len(p.calls))
	}
}
