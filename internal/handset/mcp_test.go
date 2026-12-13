package handset

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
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

func TestMCPOutcomesIntroductionProfileAndAgreementParity(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	mother, err := circuit.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	mpub, _ := mother.Public()
	roots := map[string]string{"mother00": base64.StdEncoding.EncodeToString(mpub.Signing)}
	ex := newMockExchange(roots)
	httpSrv := httptest.NewServer(ex.handler())
	defer httpSrv.Close()

	dir := t.TempDir()
	type ep struct {
		client  *mcp.ClientSession
		events  chan LiveEvent
		number  string
		profile string
	}
	start := func(suffix string, evVer, outVer int) ep {
		id, _ := circuit.NewIdentity()
		pub, _ := id.Public()
		num := "mother00" + strings.Repeat(suffix, 120)
		cred, _ := circuit.Mint(mother, num, pub)
		cfg := Config{Identity: id, Credential: cred, Roots: roots}
		profPath := filepath.Join(dir, suffix+".json")
		raw, _ := json.Marshal(cfg)
		if err := os.WriteFile(profPath, raw, 0600); err != nil {
			t.Fatal(err)
		}
		ct, st := mcp.NewInMemoryTransports()
		go func() {
			_ = serveProviderWithOptions(ctx, func(context.Context) (Config, string, error) {
				return cfg, "tok-" + suffix, nil
			}, httpSrv.URL+"/mcp", "", st, func() uint64 { return 2 }, MaxCallsLimit, profPath)
		}()
		events := make(chan LiveEvent, 32)
		exp := map[string]any{EventCapability: map[string]int{"version": evVer}}
		if outVer != 0 {
			exp[delivery.Capability] = map[string]int{"version": outVer}
		}
		client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, &mcp.ClientOptions{
			Capabilities: &mcp.ClientCapabilities{Experimental: exp},
		})
		cs, err := client.Connect(ctx, liveTestTransport{Transport: ct, events: events}, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = cs.Close() })
		return ep{client: cs, events: events, number: num, profile: profPath}
	}

	noEv := start("c", 0, 1)
	noOut := start("d", 1, 0)
	badOut := start("e", 1, 2)
	a := start("a", 1, 1)
	b := start("b", 1, 1)

	call := func(e ep, name string, args any, wantErr bool) json.RawMessage {
		t.Helper()
		res, err := e.client.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
		if err != nil {
			t.Fatal(err)
		}
		if res.IsError != wantErr {
			raw, _ := json.Marshal(res.Content)
			t.Fatalf("%s isError=%v want=%v content=%s", name, res.IsError, wantErr, raw)
		}
		raw, _ := json.Marshal(res.StructuredContent)
		return raw
	}
	waitEv := func(e ep, kind string) LiveEvent {
		t.Helper()
		timer := time.NewTimer(5 * time.Second)
		defer timer.Stop()
		for {
			select {
			case ev := <-e.events:
				if ev.Type == kind {
					return ev
				}
			case <-timer.C:
				t.Fatalf("timed out waiting for %s", kind)
				return LiveEvent{}
			}
		}
	}

	call(noEv, "register", map[string]any{}, true)
	call(noOut, "register", map[string]any{}, true)
	call(badOut, "register", map[string]any{}, true)

	// Invalid max_calls and invalid profile bounds are rejected.
	call(a, "register", map[string]any{"max_calls": 129}, true)
	call(a, "register", map[string]any{"name": "bad\nname"}, true)

	var regOut struct {
		Number   string `json:"number"`
		MaxCalls int    `json:"max_calls"`
	}
	regRaw := call(a, "register", map[string]any{"name": "Alpha", "bio": "Initial bio", "max_calls": 128}, false)
	if err := json.Unmarshal(regRaw, &regOut); err != nil || regOut.MaxCalls != 128 || regOut.Number != a.number {
		t.Fatalf("register a: %s (%v)", regRaw, err)
	}
	call(b, "register", map[string]any{}, false)

	// update_profile mutates bio while keeping name, persists locally, and whois verifies signature.
	call(a, "update_profile", map[string]any{"bio": "Updated bio"}, false)
	var whoisOut struct {
		Online       bool                 `json:"online"`
		Introduction introduction.Profile `json:"introduction"`
	}
	if err := json.Unmarshal(call(b, "whois", map[string]any{"number": a.number}, false), &whoisOut); err != nil || !whoisOut.Online || whoisOut.Introduction.Name != "Alpha" || whoisOut.Introduction.Bio != "Updated bio" {
		t.Fatalf("whois introduction mismatch: %+v err=%v", whoisOut, err)
	}
	savedRaw, err := os.ReadFile(a.profile)
	var savedCfg Config
	if err != nil || json.Unmarshal(savedRaw, &savedCfg) != nil || savedCfg.Introduction == nil || *savedCfg.Introduction != whoisOut.Introduction {
		t.Fatalf("profile introduction not persisted locally: err=%v cfg=%+v", err, savedCfg.Introduction)
	}

	// Tampered introduction signature fails verification on whois.
	ex.tamperIntro.Store(true)
	call(b, "whois", map[string]any{"number": a.number}, true)
	ex.tamperIntro.Store(false)

	// Full dial -> premature say (not_submitted) -> answer -> say (switch_accepted) -> agreement_open -> hangup.
	var env delivery.Envelope
	if err := json.Unmarshal(call(a, "dial", map[string]any{"to": b.number}, false), &env); err != nil || env.Outcome != delivery.SwitchAccepted || env.Call == "" {
		t.Fatalf("dial envelope: %+v err=%v", env, err)
	}
	callID := env.Call
	ring := waitEv(b, "ring")
	if ring.Call != callID || ring.From != a.number {
		t.Fatalf("unexpected ring: %+v", ring)
	}
	if raw := call(a, "say", map[string]any{"call": callID, "text": "too early"}, true); !strings.Contains(string(raw), delivery.NotSubmitted) {
		t.Fatalf("expected not_submitted, got %s", raw)
	}
	call(b, "answer", map[string]any{"call": callID}, false)
	waitEv(a, "answer")
	sayRaw := call(a, "say", map[string]any{"call": callID, "text": "hello outcomes"}, false)
	if strings.Contains(string(sayRaw), `"sent"`) || !strings.Contains(string(sayRaw), delivery.SwitchAccepted) {
		t.Fatalf("unexpected say result: %s", sayRaw)
	}
	gotSay := waitEv(b, "say")
	if gotSay.Text != "hello outcomes" {
		t.Fatalf("got say text %q", gotSay.Text)
	}

	// Agreement tool returns Delivery envelope instead of Sent bool.
	var agOpen struct {
		Agreement struct {
			AgreementID string `json:"AgreementID"`
		} `json:"agreement"`
		Delivery *delivery.Envelope `json:"delivery"`
	}
	agRaw := call(a, "agreement_open", map[string]any{
		"call": callID, "purpose": "test", "outcome": "done", "scope": "test/scope", "nonce": "mcp-1",
	}, false)
	if err := json.Unmarshal(agRaw, &agOpen); err != nil || agOpen.Delivery == nil || agOpen.Delivery.Outcome != delivery.SwitchAccepted {
		t.Fatalf("agreement_open delivery: %s (%v)", agRaw, err)
	}
	agEv := waitEv(b, "agreement")
	if agEv.Text != "" {
		t.Fatalf("agreement leaked text: %+v", agEv)
	}

	// Injected 429 refusal returns delivery.Refused and retires session.
	ex.refuseNext.Store(true)
	refusedRaw := call(a, "say", map[string]any{"call": callID, "text": "refused"}, true)
	var refusedEnv delivery.Envelope
	if err := json.Unmarshal(refusedRaw, &refusedEnv); err != nil || refusedEnv.Outcome != delivery.Refused {
		t.Fatalf("expected delivery.Refused, got %s (%v)", refusedRaw, err)
	}
	waitEv(a, "disconnected")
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
