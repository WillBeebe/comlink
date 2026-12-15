package handset

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/WillBeebe/comlink/internal/delivery"
	"github.com/WillBeebe/comlink/internal/introduction"
	"github.com/WillBeebe/nexum/v3/circuit"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type liveTestTransport struct {
	mcp.Transport
	events chan LiveEvent
}

func (t liveTestTransport) Connect(ctx context.Context) (mcp.Connection, error) {
	c, err := t.Transport.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return &liveTestConnection{Connection: c, events: t.events}, nil
}

type liveTestConnection struct {
	mcp.Connection
	events chan LiveEvent
	seq    uint64
}

func (c *liveTestConnection) Read(ctx context.Context) (jsonrpc.Message, error) {
	for {
		msg, err := c.Connection.Read(ctx)
		if err != nil {
			return nil, err
		}
		r, ok := msg.(*jsonrpc.Request)
		if !ok || r.Method != EventNotification {
			return msg, nil
		}
		var event LiveEvent
		if r.ID.IsValid() || json.Unmarshal(r.Params, &event) != nil || event.Version != EventVersion || event.Seq != c.seq+1 {
			return nil, errors.New("invalid or unordered live event")
		}
		c.seq = event.Seq
		select {
		case c.events <- event:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

type mockExchange struct {
	mu          sync.Mutex
	roots       map[string]string
	sessions    map[string]*mcp.ServerSession
	credentials map[string]circuit.Credential
	intro       map[string]*introduction.Signed
	calls       map[string]circuit.State
	refuseNext  atomic.Bool
	tamperIntro atomic.Bool
}

func newMockExchange(roots map[string]string) *mockExchange {
	return &mockExchange{
		roots:       roots,
		sessions:    make(map[string]*mcp.ServerSession),
		credentials: make(map[string]circuit.Credential),
		intro:       make(map[string]*introduction.Signed),
		calls:       make(map[string]circuit.State),
	}
}

func (m *mockExchange) handler() http.Handler {
	srv := mcp.NewServer(&mcp.Implementation{Name: "mock-exchange", Version: "1"}, &mcp.ServerOptions{
		Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		Capabilities: &mcp.ServerCapabilities{Logging: &mcp.LoggingCapabilities{}},
	})
	anyObjSchema := json.RawMessage(`{"type":"object","additionalProperties":true}`)
	mcp.AddTool(srv, &mcp.Tool{Name: "register", Description: "register", InputSchema: anyObjSchema}, func(_ context.Context, r *mcp.CallToolRequest, rawArgs json.RawMessage) (*mcp.CallToolResult, any, error) {
		var in struct {
			Credential   circuit.Credential   `json:"credential"`
			Proof        []byte               `json:"proof"`
			MaxCalls     int                  `json:"max_calls,omitempty"`
			Introduction *introduction.Signed `json:"introduction,omitempty"`
		}
		if err := json.Unmarshal(rawArgs, &in); err != nil {
			return nil, nil, err
		}
		if in.Credential.Admitted(m.roots) != nil || circuit.VerifyRegistration(in.Credential, r.Session.ID(), in.Proof) != nil {
			return nil, nil, errors.New("bad registration")
		}
		if in.Introduction != nil && !in.Introduction.Verify(in.Credential) {
			return nil, nil, errors.New("bad introduction")
		}
		m.mu.Lock()
		m.sessions[in.Credential.Number] = r.Session
		m.credentials[in.Credential.Number] = in.Credential
		if in.Introduction != nil {
			m.intro[in.Credential.Number] = in.Introduction
		}
		m.mu.Unlock()
		return nil, map[string]any{"ok": true, "max_calls": max(1, in.MaxCalls)}, nil
	})
	mcp.AddTool(srv, &mcp.Tool{Name: "update_profile", Description: "update_profile", InputSchema: anyObjSchema}, func(_ context.Context, _ *mcp.CallToolRequest, rawArgs json.RawMessage) (*mcp.CallToolResult, any, error) {
		var in struct {
			Introduction *introduction.Signed `json:"introduction"`
		}
		if err := json.Unmarshal(rawArgs, &in); err != nil {
			return nil, nil, err
		}
		if in.Introduction == nil {
			return nil, nil, errors.New("missing introduction")
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		for num, cred := range m.credentials {
			if in.Introduction.Verify(cred) {
				m.intro[num] = in.Introduction
				return nil, map[string]any{"updated": true}, nil
			}
		}
		return nil, nil, errors.New("unverified introduction")
	})
	mcp.AddTool(srv, &mcp.Tool{Name: "whois", Description: "whois", InputSchema: anyObjSchema}, func(_ context.Context, _ *mcp.CallToolRequest, in struct {
		Number string `json:"number"`
	}) (*mcp.CallToolResult, any, error) {
		m.mu.Lock()
		defer m.mu.Unlock()
		cred, ok := m.credentials[in.Number]
		if !ok {
			return nil, map[string]any{"online": false}, nil
		}
		out := map[string]any{"online": true, "credential": cred}
		if intro := m.intro[in.Number]; intro != nil {
			copied := *intro
			if m.tamperIntro.Load() {
				copied.Profile.Bio = "tampered bio"
			}
			out["introduction"] = copied
		}
		return nil, out, nil
	})
	mcp.AddTool(srv, &mcp.Tool{Name: "dial", Description: "dial", InputSchema: anyObjSchema}, func(ctx context.Context, _ *mcp.CallToolRequest, rawArgs json.RawMessage) (*mcp.CallToolResult, any, error) {
		var in struct {
			Packet circuit.Packet `json:"packet"`
		}
		if err := json.Unmarshal(rawArgs, &in); err != nil {
			return nil, nil, err
		}
		m.mu.Lock()
		caller, ok1 := m.credentials[in.Packet.From]
		callee, ok2 := m.credentials[in.Packet.To]
		target := m.sessions[in.Packet.To]
		m.mu.Unlock()
		if !ok1 || !ok2 || target == nil {
			return delivery.Result(delivery.Local(delivery.Refused, in.Packet.Call, in.Packet.Seq, errors.New("offline")))
		}
		st, err := circuit.Open(caller, callee, in.Packet)
		if err != nil {
			return delivery.Result(delivery.Local(delivery.Refused, in.Packet.Call, in.Packet.Seq, err))
		}
		m.mu.Lock()
		m.calls[in.Packet.Call] = st
		m.mu.Unlock()
		_ = target.Log(ctx, &mcp.LoggingMessageParams{
			Level:  "info",
			Logger: "comlink.events",
			Data:   Event{Type: "ring", Call: in.Packet.Call, Packet: in.Packet, State: &st},
		})
		return delivery.Result(delivery.Accepted(in.Packet.Call, in.Packet.Seq))
	})
	for _, action := range []string{"answer", "reject", "hangup", "say", "agree"} {
		act := action
		mcp.AddTool(srv, &mcp.Tool{Name: act, Description: act, InputSchema: anyObjSchema}, func(ctx context.Context, _ *mcp.CallToolRequest, rawArgs json.RawMessage) (*mcp.CallToolResult, any, error) {
			var in struct {
				Packet circuit.Packet `json:"packet"`
			}
			if err := json.Unmarshal(rawArgs, &in); err != nil {
				return nil, nil, err
			}
			m.mu.Lock()
			st, ok := m.calls[in.Packet.Call]
			if !ok {
				m.mu.Unlock()
				return delivery.Result(delivery.Local(delivery.CallClosed, in.Packet.Call, in.Packet.Seq, errors.New("call closed")))
			}
			next, err := circuit.Apply(st, in.Packet)
			if err != nil {
				m.mu.Unlock()
				return delivery.Result(delivery.Local(delivery.Refused, in.Packet.Call, in.Packet.Seq, err))
			}
			if act == "reject" || act == "hangup" {
				delete(m.calls, in.Packet.Call)
			} else {
				m.calls[in.Packet.Call] = next
			}
			target := m.sessions[in.Packet.To]
			m.mu.Unlock()
			if target != nil {
				_ = target.Log(ctx, &mcp.LoggingMessageParams{
					Level:  "info",
					Logger: "comlink.events",
					Data:   Event{Type: act, Call: in.Packet.Call, Packet: in.Packet},
				})
			}
			return delivery.Result(delivery.Accepted(in.Packet.Call, in.Packet.Seq))
		})
	}
	base := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, &mcp.StreamableHTTPOptions{JSONResponse: true})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && m.refuseNext.CompareAndSwap(true, false) {
			http.Error(w, "injected 429 refusal", http.StatusTooManyRequests)
			return
		}
		base.ServeHTTP(w, r)
	})
}

func TestSubmissionFailureCallbackCanReenterOperation(t *testing.T) {
	rig := newReceiveRig(t)
	p := rig.caller
	p.notify = func(e Event) {
		if p.Connected() {
			t.Error("callback preceded disconnection")
		}
		if err := p.Act(context.Background(), rig.state.ID, "hangup", ""); err == nil {
			t.Error("callback revived a discarded call")
		}
		p.Close()
	}
	done := make(chan struct{})
	go func() {
		p.operations.Lock()
		p.finishOperation(true)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("failure callback retained the operation mutex")
	}
}
