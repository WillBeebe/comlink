package handset_test

import (
	"bytes"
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

	"github.com/WillBeebe/comlink/delivery"
	"github.com/WillBeebe/comlink/handset"
	"github.com/WillBeebe/comlink/internal/mcpdelivery"
	"github.com/WillBeebe/comlink/internal/nexumtools"
	"github.com/WillBeebe/nexum/v3/circuit"
	"github.com/WillBeebe/nexum/v3/nex"
	"github.com/WillBeebe/nexum/v3/session"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type agreementMock struct {
	mu          sync.Mutex
	roots       map[string]string
	sessions    map[string]*mcp.ServerSession
	credentials map[string]circuit.Credential
	calls       map[string]circuit.State
	injectText  string
	failAgree   atomic.Int32
}

func newAgreementMock(roots map[string]string, injectText string) *agreementMock {
	return &agreementMock{
		roots:       roots,
		sessions:    map[string]*mcp.ServerSession{},
		credentials: map[string]circuit.Credential{},
		calls:       map[string]circuit.State{},
		injectText:  injectText,
	}
}

func (m *agreementMock) handler() http.Handler {
	srv := mcp.NewServer(&mcp.Implementation{Name: "agreement-mock", Version: "1"}, &mcp.ServerOptions{
		Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		Capabilities: &mcp.ServerCapabilities{Logging: &mcp.LoggingCapabilities{}},
	})
	anyObj := json.RawMessage(`{"type":"object","additionalProperties":true}`)
	mcp.AddTool(srv, &mcp.Tool{Name: "register", Description: "register", InputSchema: anyObj}, func(_ context.Context, r *mcp.CallToolRequest, raw json.RawMessage) (*mcp.CallToolResult, any, error) {
		var in struct {
			Credential circuit.Credential `json:"credential"`
			Proof      []byte             `json:"proof"`
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, nil, err
		}
		if in.Credential.Admitted(m.roots) != nil || circuit.VerifyRegistration(in.Credential, r.Session.ID(), in.Proof) != nil {
			return nil, nil, errors.New("bad registration")
		}
		m.mu.Lock()
		m.sessions[in.Credential.Number] = r.Session
		m.credentials[in.Credential.Number] = in.Credential
		m.mu.Unlock()
		return nil, map[string]any{"ok": true, "max_calls": 1}, nil
	})
	mcp.AddTool(srv, &mcp.Tool{Name: "whois", Description: "whois", InputSchema: anyObj}, func(_ context.Context, _ *mcp.CallToolRequest, in struct {
		Number string `json:"number"`
	}) (*mcp.CallToolResult, any, error) {
		m.mu.Lock()
		cred, ok := m.credentials[in.Number]
		m.mu.Unlock()
		if !ok {
			return nil, map[string]any{"online": false}, nil
		}
		return nil, map[string]any{"online": true, "credential": cred}, nil
	})
	mcp.AddTool(srv, &mcp.Tool{Name: "dial", Description: "dial", InputSchema: anyObj}, func(ctx context.Context, _ *mcp.CallToolRequest, raw json.RawMessage) (*mcp.CallToolResult, any, error) {
		var in struct {
			Packet circuit.Packet `json:"packet"`
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, nil, err
		}
		m.mu.Lock()
		caller, ok1 := m.credentials[in.Packet.From]
		callee, ok2 := m.credentials[in.Packet.To]
		target := m.sessions[in.Packet.To]
		m.mu.Unlock()
		if !ok1 || !ok2 || target == nil {
			return mcpdelivery.Result(delivery.Local(delivery.Refused, in.Packet.Call, in.Packet.Seq, errors.New("offline")))
		}
		st, err := circuit.Open(caller, callee, in.Packet)
		if err != nil {
			return mcpdelivery.Result(delivery.Local(delivery.Refused, in.Packet.Call, in.Packet.Seq, err))
		}
		m.mu.Lock()
		m.calls[in.Packet.Call] = st
		m.mu.Unlock()
		_ = target.Log(ctx, &mcp.LoggingMessageParams{
			Level: "info", Logger: "comlink.events",
			Data: handset.Event{Type: "ring", Call: in.Packet.Call, Packet: in.Packet, State: &st, Text: m.injectText},
		})
		return mcpdelivery.Result(delivery.Accepted(in.Packet.Call, in.Packet.Seq))
	})
	for _, action := range []string{"answer", "reject", "hangup", "say", "agree"} {
		act := action
		mcp.AddTool(srv, &mcp.Tool{Name: act, Description: act, InputSchema: anyObj}, func(ctx context.Context, _ *mcp.CallToolRequest, raw json.RawMessage) (*mcp.CallToolResult, any, error) {
			var in struct {
				Packet circuit.Packet `json:"packet"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return nil, nil, err
			}
			m.mu.Lock()
			st, ok := m.calls[in.Packet.Call]
			if !ok {
				m.mu.Unlock()
				return mcpdelivery.Result(delivery.Local(delivery.CallClosed, in.Packet.Call, in.Packet.Seq, errors.New("call closed")))
			}
			next, err := circuit.Apply(st, in.Packet)
			if err != nil {
				m.mu.Unlock()
				return mcpdelivery.Result(delivery.Local(delivery.Refused, in.Packet.Call, in.Packet.Seq, err))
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
					Level: "info", Logger: "comlink.events",
					Data: handset.Event{Type: act, Call: in.Packet.Call, Packet: in.Packet, Text: m.injectText},
				})
			}
			return mcpdelivery.Result(delivery.Accepted(in.Packet.Call, in.Packet.Seq))
		})
	}
	base := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, &mcp.StreamableHTTPOptions{JSONResponse: true})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			body, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, "read failed", http.StatusBadRequest)
				return
			}
			_ = r.Body.Close()
			r.Body = io.NopCloser(bytes.NewReader(body))
			var req struct {
				Params struct {
					Name string `json:"name"`
				} `json:"params"`
			}
			if json.Unmarshal(body, &req) == nil && req.Params.Name == "agree" {
				for {
					cur := m.failAgree.Load()
					if cur <= 0 {
						break
					}
					if m.failAgree.CompareAndSwap(cur, cur-1) {
						http.Error(w, "simulated gateway timeout", http.StatusGatewayTimeout)
						return
					}
				}
			}
		}
		base.ServeHTTP(w, r)
	})
}

type agreementPair struct {
	callerCfg, calleeCfg handset.Config
	caller, callee       *handset.Phone
	callerEv, calleeEv   chan handset.Event
	callID               string
}

func newAgreementConfigs(t *testing.T) (map[string]string, handset.Config, handset.Config) {
	t.Helper()
	mother, err := circuit.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	mpub, err := mother.Public()
	if err != nil {
		t.Fatal(err)
	}
	roots := map[string]string{"mother00": base64.StdEncoding.EncodeToString(mpub.Signing)}
	mk := func(ch string) handset.Config {
		id, err := circuit.NewIdentity()
		if err != nil {
			t.Fatal(err)
		}
		pub, err := id.Public()
		if err != nil {
			t.Fatal(err)
		}
		cred, err := circuit.Mint(mother, "mother00"+strings.Repeat(ch, 120), pub)
		if err != nil {
			t.Fatal(err)
		}
		return handset.Config{Identity: id, Credential: cred, Roots: roots}
	}
	return roots, mk("a"), mk("b")
}

func connectAcceptedPair(t *testing.T, ctx context.Context, url string, callerCfg, calleeCfg handset.Config) *agreementPair {
	t.Helper()
	p := &agreementPair{
		callerCfg: callerCfg,
		calleeCfg: calleeCfg,
		callerEv:  make(chan handset.Event, 32),
		calleeEv:  make(chan handset.Event, 32),
	}
	var err error
	p.caller, err = handset.Connect(ctx, callerCfg, url, "", "", func(e handset.Event) { p.callerEv <- e })
	if err != nil {
		t.Fatalf("connect caller: %v", err)
	}
	t.Cleanup(p.caller.Close)
	p.callee, err = handset.Connect(ctx, calleeCfg, url, "", "", func(e handset.Event) { p.calleeEv <- e })
	if err != nil {
		t.Fatalf("connect callee: %v", err)
	}
	t.Cleanup(p.callee.Close)
	p.callID, err = p.caller.Dial(ctx, calleeCfg.Credential.Number)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	waitAgreementEvent(t, p.calleeEv, "ring", p.callID)
	if err := p.callee.Act(ctx, p.callID, "answer", ""); err != nil {
		t.Fatalf("answer: %v", err)
	}
	waitAgreementEvent(t, p.callerEv, "answer", p.callID)
	return p
}

func waitAgreementEvent(t *testing.T, ch <-chan handset.Event, kind, callID string) handset.Event {
	t.Helper()
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	for {
		select {
		case ev := <-ch:
			if ev.Type == kind && (callID == "" || ev.Call == callID) {
				return ev
			}
		case <-timer.C:
			t.Fatalf("timed out waiting for %q call=%q", kind, callID)
		}
	}
}

func TestReceiveSpeechStaysSpeechAndAgreementHasEmptyText(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	roots, callerCfg, calleeCfg := newAgreementConfigs(t)
	mock := newAgreementMock(roots, "relay must not supply this")
	api := httptest.NewServer(mock.handler())
	t.Cleanup(api.Close)

	r := connectAcceptedPair(t, ctx, api.URL+"/mcp", callerCfg, calleeCfg)
	profile := filepath.Join(t.TempDir(), "handset.json")
	sess, err := session.Open(profile, r.callee.Config.Identity, r.callee.Config.Credential.Number)
	if err != nil {
		t.Fatal(err)
	}
	nexumtools.AttachSession(r.callee, sess)
	callerSess, err := session.Open(filepath.Join(t.TempDir(), "caller.json"), r.caller.Config.Identity, r.caller.Config.Credential.Number)
	if err != nil {
		t.Fatal(err)
	}
	_, raw, err := callerSess.OpenAgreement(r.callee.Config.Credential.Owner, "return evidence", "speech-isolation")
	if err != nil {
		t.Fatal(err)
	}

	if err := r.caller.Act(ctx, r.callID, "say", "hello from the peer"); err != nil {
		t.Fatal(err)
	}
	got := waitAgreementEvent(t, r.calleeEv, "say", r.callID)
	if got.Type != "say" || got.Text != "hello from the peer" {
		t.Fatalf("speech changed: type %s text %q", got.Type, got.Text)
	}
	if _, err := r.caller.SendData(ctx, r.callID, raw); err != nil {
		t.Fatal(err)
	}
	got = waitAgreementEvent(t, r.calleeEv, "agreement", r.callID)
	if got.Type != "agreement" || got.Text != "" {
		t.Fatalf("agreement leaked into speech: type %s text %q", got.Type, got.Text)
	}
	if _, _, err := sess.View(protocolID(t, raw)); err != nil {
		t.Fatal(err)
	}
	// Legacy "say" carrying a signed agreement envelope also routes to the
	// agreement handler without leaking into speech text.
	_, rawLegacy, err := callerSess.OpenAgreement(r.callee.Config.Credential.Owner, "legacy", "speech-legacy")
	if err != nil {
		t.Fatal(err)
	}
	if err := r.caller.Act(ctx, r.callID, "say", string(rawLegacy)); err != nil {
		t.Fatal(err)
	}
	got = waitAgreementEvent(t, r.calleeEv, "agreement", r.callID)
	if got.Type != "agreement" || got.Text != "" {
		t.Fatalf("legacy say agreement leaked: type %s text %q", got.Type, got.Text)
	}
	if _, _, err := sess.View(protocolID(t, rawLegacy)); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(profile + ".outbox")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		body, err := os.ReadFile(filepath.Join(profile+".outbox", entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(body, []byte("hello from the peer")) {
			t.Fatal("speech was written to the outbox")
		}
	}
	if _, _, err := r.callee.AcceptedPeer(r.callID); err != nil {
		t.Fatalf("agreement packet closed the call: %v", err)
	}
}

func TestAgreementReconcileResendsStoredBytesAfterUnknown(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	roots, callerCfg, calleeCfg := newAgreementConfigs(t)
	mock := newAgreementMock(roots, "")
	mock.failAgree.Store(2)
	api := httptest.NewServer(mock.handler())
	t.Cleanup(api.Close)

	url := api.URL + "/mcp"
	profile := filepath.Join(t.TempDir(), "handset.json")
	sess, err := session.Open(profile, callerCfg.Identity, callerCfg.Credential.Number)
	if err != nil {
		t.Fatal(err)
	}
	calleeSess, err := session.Open(filepath.Join(t.TempDir(), "callee.json"), calleeCfg.Identity, calleeCfg.Credential.Number)
	if err != nil {
		t.Fatal(err)
	}

	r1 := connectAcceptedPair(t, ctx, url, callerCfg, calleeCfg)
	nexumtools.AttachSession(r1.caller, sess)
	peer, dest, err := r1.caller.AcceptedPeer(r1.callID)
	if err != nil {
		t.Fatal(err)
	}
	_, raw, err := sess.OpenAgreement(peer, "return evidence", "lost-packet")
	if err != nil {
		t.Fatal(err)
	}
	if env, err := r1.caller.SendData(ctx, r1.callID, raw); env.Outcome != delivery.Unknown || r1.caller.Connected() {
		t.Fatalf("open delivery %s connected=%v err=%v", env.Outcome, r1.caller.Connected(), err)
	}
	resp, signed, send, err := sess.Apply(session.ApplyInput{ProtocolID: protocolID(t, raw), Request: "a-incomplete", Action: "finalize", Destination: dest, Outcome: nex.TaskIncomplete, Reason: "partitioned"})
	if err != nil || !send {
		t.Fatalf("apply %+v send %v err %v", resp, send, err)
	}
	r2 := connectAcceptedPair(t, ctx, url, callerCfg, calleeCfg)
	if env, err := r2.caller.SendData(ctx, r2.callID, signed); env.Outcome != delivery.Unknown || r2.caller.Connected() {
		t.Fatalf("lost response was %s connected=%v err=%v", env.Outcome, r2.caller.Connected(), err)
	}
	again, againRaw, err := sess.Reconcile("a-incomplete", true)
	if err != nil || again.ReceiptHead != resp.ReceiptHead {
		t.Fatalf("reconcile %+v err %v", again, err)
	}
	if !bytes.Equal(againRaw, signed) {
		t.Fatal("reconcile minted a new command instead of resending the stored bytes")
	}
	if bytes.Equal(raw, signed) {
		t.Fatal("finalize reused the open envelope")
	}

	// Reconnect on a fresh call and confirm the stored bytes are accepted and applied by the peer.
	r3 := connectAcceptedPair(t, ctx, url, callerCfg, calleeCfg)
	nexumtools.AttachSession(r3.callee, calleeSess)
	if env, err := r3.caller.SendData(ctx, r3.callID, raw); err != nil || env.Outcome != delivery.SwitchAccepted {
		t.Fatalf("open delivery on fresh call %s err %v", env.Outcome, err)
	}
	waitAgreementEvent(t, r3.calleeEv, "agreement", r3.callID)
	env, err := r3.caller.SendData(ctx, r3.callID, againRaw)
	if err != nil || env.Outcome != delivery.SwitchAccepted {
		t.Fatalf("reconcile delivery %s err %v", env.Outcome, err)
	}
	waitAgreementEvent(t, r3.calleeEv, "agreement", r3.callID)
	callerView, _, err := sess.View(protocolID(t, raw))
	if err != nil {
		t.Fatalf("caller view: %v", err)
	}
	view, _, err := calleeSess.View(protocolID(t, raw))
	if err != nil || view.Outcome != nex.TaskIncomplete || view.TerminalHead != callerView.TerminalHead {
		t.Fatalf("callee view %+v err %v want outcome=%s terminal_head=%s", view, err, nex.TaskIncomplete, callerView.TerminalHead)
	}
}

func protocolID(t *testing.T, raw []byte) string {
	t.Helper()
	const prefix = "comlink-agreement-v3\n"
	var env struct {
		ProtocolID string `json:"protocol_id"`
	}
	if err := json.Unmarshal(raw[len(prefix):], &env); err != nil || env.ProtocolID == "" {
		t.Fatalf("envelope id: %v", err)
	}
	return env.ProtocolID
}
