package handset

import (
	"context"
	"net/http"
	"testing"

	"github.com/WillBeebe/comlink/internal/delivery"
	"github.com/WillBeebe/nexum/v3/circuit"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Test-only exports allowing external package handset_test files to reuse
// internal handset harnesses alongside internal/nexumtools without introducing
// an import cycle into package handset.

type MockExchange = mockExchange

var (
	NewMockExchange              = newMockExchange
	DeterministicCircuitIdentity = deterministicCircuitIdentity
)

func (m *mockExchange) Handler() http.Handler { return m.handler() }
func (m *mockExchange) SetRefuseNext(v bool)  { m.refuseNext.Store(v) }
func (m *mockExchange) SetTamperIntro(v bool) { m.tamperIntro.Store(v) }

func NewLiveTestTransport(base mcp.Transport, events chan LiveEvent) mcp.Transport {
	return liveTestTransport{Transport: base, events: events}
}

func NewTestPhone(cfg Config, maxCalls int, notify func(Event)) *Phone {
	return &Phone{
		Config:   cfg,
		maxCalls: maxCalls,
		calls:    map[string]*liveCall{},
		notify:   notify,
		done:     make(chan struct{}),
	}
}

func (p *Phone) SetLiveCallForTest(id string, state circuit.State, key []byte) {
	p.mu.Lock()
	p.calls[id] = &liveCall{State: state, Key: key}
	p.mu.Unlock()
}

func (p *Phone) SetPacketSubmitForTest(fn func(context.Context, string, string, string) (delivery.Envelope, error)) {
	p.packetSubmit = fn
}

func (p *Phone) SealNextForTest(call, action string, plain []byte) (circuit.Packet, error) {
	p.mu.Lock()
	c := p.calls[call]
	p.mu.Unlock()
	c.opMu.Lock()
	defer c.opMu.Unlock()
	p.mu.Lock()
	defer p.mu.Unlock()
	to := c.State.Callee.Number
	if to == p.Config.Credential.Number {
		to = c.State.Caller.Number
	}
	pkt := circuit.Packet{
		Kind:     "comlink.circuit",
		Call:     call,
		Epoch:    c.State.Dial.Epoch,
		From:     p.Config.Credential.Number,
		To:       to,
		Type:     action,
		Seq:      c.State.Sequences[p.Config.Credential.Number] + 1,
		Previous: c.State.Head,
	}
	if err := circuit.Seal(c.Key, plain, &pkt, p.Config.Identity); err != nil {
		return pkt, err
	}
	next, err := circuit.Apply(c.State, pkt)
	if err != nil {
		return pkt, err
	}
	c.State = next
	return pkt, nil
}

func (p *Phone) ReceiveForTest(ev Event) { p.receive(ev) }

func (p *Phone) CallCountForTest() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.calls)
}

type TestReceiveRig struct {
	raw    *receiveRig
	Caller *Phone
	Callee *Phone
	CallID string
}

func NewTestReceiveRig(t *testing.T, accept bool) *TestReceiveRig {
	t.Helper()
	r := newReceiveRig(t)
	if accept {
		acceptCall(t, r)
	}
	return &TestReceiveRig{
		raw:    r,
		Caller: r.caller,
		Callee: r.callee,
		CallID: r.state.ID,
	}
}

func (r *TestReceiveRig) CalleeEvents() []Event { return r.raw.calleeEvents }
