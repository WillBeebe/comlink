package exchange_test

// These tests cross real HTTP MCP sessions, the Go gateway, a real BEAM
// process, and the imported Nex codec. No switch or transport is mocked.
import (
	"bytes"
	"context"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/WillBeebe/comlink/internal/delivery"
	"github.com/WillBeebe/comlink/internal/exchange"
	"github.com/WillBeebe/comlink/internal/handset"
	"github.com/WillBeebe/nexum/v3/circuit"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type acceptanceEvent struct {
	Type   string         `json:"type"`
	Call   string         `json:"call"`
	From   string         `json:"from"`
	Packet circuit.Packet `json:"packet"`
	State  *circuit.State `json:"state"`
	Text   string         `json:"text"`
}

type acceptanceAgent struct {
	identity   circuit.Identity
	credential circuit.Credential
	session    *mcp.ClientSession
	events     chan acceptanceEvent
}

type acceptanceWire struct {
	base           http.RoundTripper
	token          string
	mu             sync.Mutex
	speech         [][]byte // ephemeral test observation; never written to an artifact
	speechSessions []string
}

func (w *acceptanceWire) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+w.token)
	return w.base.RoundTrip(r)
}

func (w *acceptanceWire) observe(next http.Handler) http.Handler {
	return http.HandlerFunc(func(response http.ResponseWriter, r *http.Request) {
		if r.Body != nil {
			body, err := io.ReadAll(io.LimitReader(r.Body, 200*1024))
			_ = r.Body.Close()
			if err != nil {
				http.Error(response, "test observation failed", 500)
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
			var call struct {
				Params struct {
					Name string `json:"name"`
				} `json:"params"`
			}
			if json.Unmarshal(body, &call) == nil && call.Params.Name == "say" {
				w.mu.Lock()
				w.speech = append(w.speech, body)
				w.speechSessions = append(w.speechSessions, r.Header.Get("Mcp-Session-Id"))
				w.mu.Unlock()
			}
		}
		next.ServeHTTP(response, r)
	})
}

type acceptanceRig struct {
	ctx     context.Context
	gateway *exchange.Gateway
	url     string
	wire    *acceptanceWire
	mother  circuit.Identity
	a, b    *acceptanceAgent
}

func acceptanceStart(t *testing.T) *acceptanceRig {
	t.Helper()
	switchPath, codecPath := os.Getenv("COMLINK_TEST_SWITCH"), os.Getenv("COMLINK_TEST_CODEC")
	if switchPath == "" || codecPath == "" {
		t.Skip("real BEAM acceptance requires COMLINK_TEST_SWITCH and COMLINK_TEST_CODEC; see notes/exchange-acceptance.md")
	}
	for _, p := range []string{switchPath, codecPath} {
		if !filepath.IsAbs(p) {
			t.Fatal("acceptance executable paths must be absolute")
		}
		if _, err := os.Stat(p); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 55*time.Second)
	t.Cleanup(cancel)
	mother, err := circuit.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := mother.Public()
	if err != nil {
		t.Fatal(err)
	}
	g, err := exchange.New(ctx, switchPath, codecPath, map[string]string{"mother00": base64.StdEncoding.EncodeToString(pub.Signing)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		g.Close()
		select {
		case <-g.Bridge.Done():
		case <-time.After(5 * time.Second):
			t.Error("acceptance exchange process did not exit during cleanup")
		}
	})
	wire := &acceptanceWire{base: http.DefaultTransport, token: circuit.RandomID()}
	server := httptest.NewServer(wire.observe(g.Handler(wire.token)))
	t.Cleanup(server.Close)
	rig := &acceptanceRig{ctx: ctx, gateway: g, url: server.URL + "/mcp", wire: wire, mother: mother}
	rig.a = rig.agent(t, "a")
	rig.b = rig.agent(t, "b")
	return rig
}

func (r *acceptanceRig) agent(t *testing.T, suffix string) *acceptanceAgent {
	t.Helper()
	i, err := circuit.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := i.Public()
	if err != nil {
		t.Fatal(err)
	}
	c, err := circuit.Mint(r.mother, "mother00"+strings.Repeat(suffix, 120), pub)
	if err != nil {
		t.Fatal(err)
	}
	a := &acceptanceAgent{identity: i, credential: c, events: make(chan acceptanceEvent, 64)}
	client := mcp.NewClient(&mcp.Implementation{Name: "comlink-acceptance-agent-" + suffix, Version: "1"}, &mcp.ClientOptions{
		LoggingMessageHandler: func(_ context.Context, req *mcp.LoggingMessageRequest) {
			if req.Params.Logger != "comlink.events" {
				return
			}
			raw, err := json.Marshal(req.Params.Data)
			if err != nil {
				return
			}
			var event acceptanceEvent
			if json.Unmarshal(raw, &event) == nil {
				select {
				case a.events <- event:
				case <-r.ctx.Done():
				}
			}
		},
	})
	a.session, err = client.Connect(r.ctx, &mcp.StreamableClientTransport{Endpoint: r.url, HTTPClient: &http.Client{Transport: r.wire}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.session.Close() })
	if err := a.session.SetLoggingLevel(r.ctx, &mcp.SetLoggingLevelParams{Level: "info"}); err != nil {
		t.Fatal(err)
	}
	return a
}

func acceptanceTool(ctx context.Context, a *acceptanceAgent, name string, args any, out any) error {
	result, err := a.session.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		return err
	}
	if result.IsError {
		return fmt.Errorf("%s refused", name)
	}
	if out == nil {
		return nil
	}
	if result.StructuredContent != nil {
		raw, err := json.Marshal(result.StructuredContent)
		if err != nil {
			return err
		}
		return json.Unmarshal(raw, out)
	}
	for _, c := range result.Content {
		if text, ok := c.(*mcp.TextContent); ok {
			return json.Unmarshal([]byte(text.Text), out)
		}
	}
	return fmt.Errorf("%s omitted result", name)
}

func (r *acceptanceRig) register(t *testing.T, a *acceptanceAgent) {
	t.Helper()
	err := acceptanceTool(r.ctx, a, "register", map[string]any{"credential": a.credential, "proof": circuit.RegistrationProof(a.identity, a.session.ID())}, nil)
	if err != nil {
		t.Fatal(err)
	}
}

func (r *acceptanceRig) submit(a *acceptanceAgent, p circuit.Packet, out any) error {
	return acceptanceTool(r.ctx, a, p.Type, map[string]any{"packet": p}, out)
}

func (r *acceptanceRig) event(t *testing.T, a *acceptanceAgent, kind, call string) acceptanceEvent {
	t.Helper()
	timer := time.NewTimer(38 * time.Second)
	defer timer.Stop()
	for {
		select {
		case event := <-a.events:
			if event.Type == kind && (event.Call == call || event.Packet.Call == call) {
				return event
			}
		case <-timer.C:
			t.Fatalf("missing %s notification", kind)
		case <-r.ctx.Done():
			t.Fatalf("acceptance deadline waiting for %s", kind)
		}
	}
}

func acceptancePacket(a *acceptanceAgent, s circuit.State, kind string) circuit.Packet {
	to := s.Callee.Number
	if a.credential.Number == to {
		to = s.Caller.Number
	}
	return circuit.Packet{Kind: "comlink.circuit", Call: s.ID, Epoch: s.Dial.Epoch, From: a.credential.Number, To: to, Type: kind, Seq: s.Sequences[a.credential.Number] + 1, Previous: s.Head}
}

func (r *acceptanceRig) dial(t *testing.T) (circuit.State, *ecdh.PrivateKey, circuit.Packet) {
	t.Helper()
	key, err := circuit.Ephemeral()
	if err != nil {
		t.Fatal(err)
	}
	p := circuit.Packet{Kind: "comlink.circuit", Call: circuit.RandomID(), Epoch: circuit.SessionEpoch(r.a.session.ID()), From: r.a.credential.Number, To: r.b.credential.Number, Type: "dial", Seq: 1, Key: key.PublicKey().Bytes()}
	p.Sign(r.a.identity)
	var env delivery.Envelope
	if err := r.submit(r.a, p, &env); err != nil {
		t.Fatal(err)
	}
	if env.Outcome != delivery.SwitchAccepted || env.Call != p.Call || env.Seq != p.Seq {
		t.Fatalf("dial outcome %+v", env)
	}
	state, err := circuit.Open(r.a.credential, r.b.credential, p)
	if err != nil {
		t.Fatal(err)
	}
	event := r.event(t, r.b, "ring", p.Call)
	verified, err := circuit.Open(r.a.credential, r.b.credential, event.Packet)
	if err != nil || state.Head != verified.Head || state.Phase != "ringing" {
		t.Fatal("ring was not a verified Nex circuit")
	}
	if event.Packet.Epoch == r.a.session.ID() {
		t.Fatal("ring leaks an actionable MCP session ID")
	}
	return state, key, p
}

func (r *acceptanceRig) answer(t *testing.T, s circuit.State, callerKey *ecdh.PrivateKey) (circuit.State, []byte, []byte) {
	t.Helper()
	calleeKey, err := circuit.Ephemeral()
	if err != nil {
		t.Fatal(err)
	}
	p := acceptancePacket(r.b, s, "answer")
	p.Key = calleeKey.PublicKey().Bytes()
	p.Sign(r.b.identity)
	if err := r.submit(r.b, p, nil); err != nil {
		t.Fatal(err)
	}
	event := r.event(t, r.a, "answer", s.ID)
	s, err = circuit.Apply(s, event.Packet)
	if err != nil {
		t.Fatal(err)
	}
	aKey, err := circuit.Key(callerKey, p.Key, s)
	if err != nil {
		t.Fatal(err)
	}
	bKey, err := circuit.Key(calleeKey, s.Dial.Key, s)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(aKey, bKey) {
		t.Fatal("endpoint keys disagree")
	}
	return s, aKey, bKey
}

func TestMCPCircuitAcceptance(t *testing.T) {
	r := acceptanceStart(t)
	foreignMother, err := circuit.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	foreignCredential, err := circuit.Mint(foreignMother, r.a.credential.Number, r.a.credential.Owner)
	if err != nil {
		t.Fatal(err)
	}
	if acceptanceTool(r.ctx, r.a, "register", map[string]any{"credential": foreignCredential, "proof": circuit.RegistrationProof(r.a.identity, r.a.session.ID())}, nil) == nil {
		t.Fatal("unadmitted Mother accepted")
	}
	// A valid credential does not replace proof of this endpoint/session.
	for _, proof := range [][]byte{circuit.RegistrationProof(r.b.identity, r.a.session.ID()), circuit.RegistrationProof(r.a.identity, r.b.session.ID())} {
		if acceptanceTool(r.ctx, r.a, "register", map[string]any{"credential": r.a.credential, "proof": proof}, nil) == nil {
			t.Fatal("invalid registration accepted")
		}
	}
	r.register(t, r.a)
	r.register(t, r.b)
	s, ephemeral, originalDial := r.dial(t)
	premature := acceptancePacket(r.a, s, "say")
	premature.Body = make([]byte, 28)
	premature.Sign(r.a.identity)
	if r.submit(r.a, premature, nil) == nil {
		t.Fatal("speech accepted before answer")
	}
	s, aKey, bKey := r.answer(t, s, ephemeral)
	acceptedHead := s.Head
	text := []byte("acceptance-secret-" + circuit.RandomID())
	var last circuit.Packet
	for _, from := range []*acceptanceAgent{r.a, r.b} {
		to, key, peerKey := r.b, aKey, bKey
		if from == r.b {
			to, key, peerKey = r.a, bKey, aKey
		}
		p := acceptancePacket(from, s, "say")
		if err := circuit.Seal(key, text, &p, from.identity); err != nil {
			t.Fatal(err)
		}
		bad := p
		bad.Body = bytes.Clone(p.Body)
		bad.Body[0] ^= 1
		if r.submit(from, bad, nil) == nil {
			t.Fatal("tampered speech accepted")
		}
		if r.submit(to, p, nil) == nil {
			t.Fatal("packet accepted from another MCP identity")
		}
		if err := r.submit(from, p, nil); err != nil {
			t.Fatal(err)
		}
		event := r.event(t, to, "say", s.ID)
		plain, err := circuit.Unseal(peerKey, event.Packet, from.credential.Owner)
		if err != nil || !bytes.Equal(plain, text) {
			t.Fatal("peer failed to decrypt exact speech")
		}
		if event.State != nil {
			t.Fatal("speech notification contains a state snapshot")
		}
		if r.submit(from, p, nil) == nil {
			t.Fatal("speech replay accepted")
		}
		s, err = circuit.Apply(s, p)
		if err != nil {
			t.Fatal(err)
		}
		if s.Head != acceptedHead {
			t.Fatal("speech entered the circuit receipt chain")
		}
		last = p
	}
	agreeHead := s.Head
	agreeText := []byte("agreement-secret-" + circuit.RandomID())
	agree := acceptancePacket(r.a, s, "agree")
	if err := circuit.Seal(aKey, agreeText, &agree, r.a.identity); err != nil {
		t.Fatal(err)
	}
	if err := r.submit(r.a, agree, nil); err != nil {
		t.Fatal(err)
	}
	agreeEvent := r.event(t, r.b, "agree", s.ID)
	agreePlain, err := circuit.Unseal(bKey, agreeEvent.Packet, r.a.credential.Owner)
	if err != nil || !bytes.Equal(agreePlain, agreeText) {
		t.Fatal("peer failed to decrypt agree packet")
	}
	if agreeEvent.State != nil {
		t.Fatal("agree notification contains a state snapshot")
	}
	if r.submit(r.a, agree, nil) == nil {
		t.Fatal("agree replay accepted")
	}
	s, err = circuit.Apply(s, agree)
	if err != nil {
		t.Fatal(err)
	}
	if s.Head != agreeHead {
		t.Fatal("agree entered the circuit receipt chain")
	}
	r.wire.mu.Lock()
	for _, raw := range r.wire.speech {
		if bytes.Contains(raw, text) || bytes.Contains(raw, agreeText) || bytes.Contains(raw, []byte(base64.StdEncoding.EncodeToString(aKey))) {
			t.Error("endpoint plaintext or speech key crossed HTTP")
		}
	}
	r.wire.mu.Unlock()
	hangup := acceptancePacket(r.a, s, "hangup")
	hangup.Sign(r.a.identity)
	if err := r.submit(r.a, hangup, nil); err != nil {
		t.Fatal(err)
	}
	r.event(t, r.b, "closed", s.ID)
	if r.submit(r.b, last, nil) == nil {
		t.Fatal("speech accepted after hangup")
	}
	if r.submit(r.a, originalDial, nil) == nil {
		t.Fatal("closed circuit reopened by replaying its original dial")
	}
	// Reconnect the same identity. A fresh session must not make a captured
	// registration proof or old signed dial useful again.
	oldAgent := r.a
	if err := oldAgent.session.Close(); err != nil {
		t.Fatal(err)
	}
	r.awaitOffline(t, r.b, oldAgent.credential.Number)
	r.a = r.agent(t, "c")
	r.a.identity, r.a.credential = oldAgent.identity, oldAgent.credential
	oldProof := circuit.RegistrationProof(oldAgent.identity, oldAgent.session.ID())
	if acceptanceTool(r.ctx, r.a, "register", map[string]any{"credential": r.a.credential, "proof": oldProof}, nil) == nil {
		t.Fatal("registration proof replayed after reconnect")
	}
	r.register(t, r.a)
	if r.submit(r.a, originalDial, nil) == nil {
		t.Fatal("old dial replayed in a new session")
	}
	t.Log("two real MCP sessions: authenticated, answered, bidirectional encrypted speech, agree packet does not enter the receipt chain, tamper/replay rejected, terminal hangup")
}

func (r *acceptanceRig) awaitOffline(t *testing.T, observer *acceptanceAgent, number string) {
	t.Helper()
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	for {
		var presence struct {
			Online bool `json:"online"`
		}
		if err := acceptanceTool(r.ctx, observer, "whois", map[string]any{"number": number}, &presence); err != nil {
			t.Fatal(err)
		}
		if !presence.Online {
			return
		}
		select {
		case <-tick.C:
		case <-deadline.C:
			t.Fatal("closed MCP session remains listed")
		}
	}
}

func TestMCPRejectAndDisconnect(t *testing.T) {
	r := acceptanceStart(t)
	r.register(t, r.a)
	r.register(t, r.b)
	s, _, dial := r.dial(t)
	reject := acceptancePacket(r.b, s, "reject")
	reject.Sign(r.b.identity)
	if err := r.submit(r.b, reject, nil); err != nil {
		t.Fatal(err)
	}
	r.event(t, r.a, "closed", s.ID)
	if r.submit(r.a, dial, nil) == nil {
		t.Fatal("rejected circuit reopened")
	}
	s, ephemeral, _ := r.dial(t)
	s, _, _ = r.answer(t, s, ephemeral)
	if err := r.b.session.Close(); err != nil {
		t.Fatal(err)
	}
	r.event(t, r.a, "closed", s.ID)
	var presence struct {
		Online bool `json:"online"`
	}
	if err := acceptanceTool(r.ctx, r.a, "whois", map[string]any{"number": r.b.credential.Number}, &presence); err != nil {
		t.Fatal(err)
	}
	if presence.Online {
		t.Fatal("disconnected agent remains listed")
	}
	p := acceptancePacket(r.a, s, "hangup")
	p.Sign(r.a.identity)
	if r.submit(r.a, p, nil) == nil {
		t.Fatal("disconnected circuit is still alive")
	}
}

func TestMCPUnansweredCircuitExpires(t *testing.T) {
	r := acceptanceStart(t)
	r.register(t, r.a)
	r.register(t, r.b)
	s, _, original := r.dial(t)
	r.event(t, r.a, "closed", s.ID)
	if r.submit(r.a, original, nil) == nil {
		t.Fatal("expired circuit reopened")
	}
}

// Local handsets negotiate the transient extension. Remote acceptance clients
// above continue to inspect the exchange's ciphertext-only notifications.
type handsetAcceptanceTransport struct {
	mcp.Transport
	events chan acceptanceEvent
}

func (t handsetAcceptanceTransport) Connect(ctx context.Context) (mcp.Connection, error) {
	conn, err := t.Transport.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return &handsetAcceptanceConnection{Connection: conn, events: t.events}, nil
}

type handsetAcceptanceConnection struct {
	mcp.Connection
	events chan acceptanceEvent
	seq    uint64
}

func (c *handsetAcceptanceConnection) Read(ctx context.Context) (jsonrpc.Message, error) {
	for {
		message, err := c.Connection.Read(ctx)
		if err != nil {
			return nil, err
		}
		request, ok := message.(*jsonrpc.Request)
		if !ok || request.Method != handset.EventNotification {
			return message, nil
		}
		var live handset.LiveEvent
		if request.ID.IsValid() || json.Unmarshal(request.Params, &live) != nil || live.Version != handset.EventVersion || live.Seq != c.seq+1 {
			return nil, fmt.Errorf("invalid or unordered handset event")
		}
		c.seq = live.Seq
		select {
		case c.events <- acceptanceEvent{Type: live.Type, Call: live.Call, From: live.From, Text: live.Text}:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

func (r *acceptanceRig) handset(t *testing.T, identity *acceptanceAgent) *acceptanceAgent {
	t.Helper()
	dir := t.TempDir()
	pub, err := r.mother.Public()
	if err != nil {
		t.Fatal(err)
	}
	cfg := handset.Config{Identity: identity.identity, Credential: identity.credential, Roots: map[string]string{"mother00": base64.StdEncoding.EncodeToString(pub.Signing)}}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	configPath, tokenPath := filepath.Join(dir, "endpoint.json"), filepath.Join(dir, "pilot-token")
	if err := os.WriteFile(configPath, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tokenPath, []byte(r.wire.token), 0600); err != nil {
		t.Fatal(err)
	}
	a := &acceptanceAgent{identity: identity.identity, credential: identity.credential, events: make(chan acceptanceEvent, 64)}
	client := mcp.NewClient(&mcp.Implementation{Name: "acceptance-stdio-agent", Version: "1"}, &mcp.ClientOptions{
		Capabilities: handset.RuntimeCapabilities(),
		LoggingMessageHandler: func(_ context.Context, _ *mcp.LoggingMessageRequest) {
			t.Error("local handset event reached a diagnostic log handler")
		},
	})
	command := exec.CommandContext(r.ctx, os.Getenv("COMLINK_TEST_CODEC"), "mcp", "--file", configPath, "--token-file", tokenPath, "--endpoint", r.url)
	command.Dir = dir
	a.session, err = client.Connect(r.ctx, handsetAcceptanceTransport{Transport: &mcp.CommandTransport{Command: command, TerminateDuration: time.Second}, events: a.events}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.session.Close() })
	if err := a.session.SetLoggingLevel(r.ctx, &mcp.SetLoggingLevelParams{Level: "info"}); err != nil {
		t.Fatal(err)
	}
	if err := acceptanceTool(r.ctx, a, "register", struct{}{}, nil); err != nil {
		t.Fatal(err)
	}
	return a
}

func requireHandsetTools(t *testing.T, tools *mcp.ListToolsResult) {
	t.Helper()
	found := map[string]bool{}
	for _, tool := range tools.Tools {
		found[tool.Name] = true
	}
	expected := []string{
		"register", "dial", "answer", "reject", "say", "hangup", "whois",
		"update_profile", "my_number", "contacts_list", "contacts_save", "contacts_remove",
		"agreement_open", "agreement_apply", "agreement_view", "agreement_reconcile",
		"agreement_broadcast", "accord_open", "accord_apply", "accord_view", "handoff_send", "handoff_verify",
		"twophase_open", "twophase_propose", "twophase_attest", "twophase_freeze",
		"twophase_vote", "twophase_threshold_partial", "twophase_tally", "twophase_view",
		"causal_sod_verify", "streaming_report_verify",
	}
	for _, name := range expected {
		if !found[name] {
			t.Fatalf("missing handset tool %s", name)
		}
	}
	if len(found) != len(expected) || len(tools.Tools) != len(expected) {
		t.Fatalf("expected %d unique handset tools, got %d entries: %v", len(expected), len(tools.Tools), found)
	}
}

func TestMCPHandsetProcesses(t *testing.T) {
	r := acceptanceStart(t)
	a, b := r.handset(t, r.a), r.handset(t, r.b)
	tools, err := a.session.ListTools(r.ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	requireHandsetTools(t, tools)
	var opened delivery.Envelope
	if err := acceptanceTool(r.ctx, a, "dial", map[string]string{"to": b.credential.Number}, &opened); err != nil || opened.Outcome != delivery.SwitchAccepted || opened.Call == "" {
		t.Fatal(err, opened)
	}
	r.event(t, b, "ring", opened.Call)
	if acceptanceTool(r.ctx, a, "say", map[string]string{"call": opened.Call, "text": "premature"}, nil) == nil {
		t.Fatal("handset sent before answer")
	}
	if err := acceptanceTool(r.ctx, b, "answer", map[string]string{"call": opened.Call}, nil); err != nil {
		t.Fatal(err)
	}
	r.event(t, a, "answer", opened.Call)
	marker := "stdio-agent-secret-" + circuit.RandomID()
	for _, direction := range [][2]*acceptanceAgent{{a, b}, {b, a}} {
		if err := acceptanceTool(r.ctx, direction[0], "say", map[string]string{"call": opened.Call, "text": marker}, nil); err != nil {
			t.Fatal(err)
		}
		event := r.event(t, direction[1], "say", opened.Call)
		if event.Text != marker {
			t.Fatal("local agent did not receive exact decrypted text")
		}
		if len(event.Packet.Body) != 0 {
			t.Fatal("local notification retained network ciphertext")
		}
	}
	r.wire.mu.Lock()
	if len(r.wire.speech) != 2 {
		t.Error("expected exactly two encrypted network speech requests")
	}
	for _, raw := range r.wire.speech {
		if bytes.Contains(raw, []byte(marker)) || bytes.Contains(raw, []byte("premature")) {
			t.Error("handset leaked plaintext to remote MCP")
		}
	}
	r.wire.mu.Unlock()
	if err := acceptanceTool(r.ctx, a, "hangup", map[string]string{"call": opened.Call}, nil); err != nil {
		t.Fatal(err)
	}
	r.event(t, b, "closed", opened.Call)
	if acceptanceTool(r.ctx, b, "say", map[string]string{"call": opened.Call, "text": "too late"}, nil) == nil {
		t.Fatal("handset sent after hangup")
	}
	t.Log("two independent stdio handset processes: all twenty-one MCP tools discovered, encrypted conversation completed through Elixir")
}

func TestMCPCodecCrashStopsExchange(t *testing.T) {
	codec := os.Getenv("COMLINK_TEST_CODEC")
	if codec == "" || os.Getenv("COMLINK_TEST_SWITCH") == "" {
		t.Skip("real BEAM acceptance executable paths required")
	}
	dir := t.TempDir()
	pidFile, wrapper := filepath.Join(dir, "codec.pid"), filepath.Join(dir, "codec-wrapper")
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'" }
	// Instrument only the child PID, then exec the actual Nex codec. No
	// protocol behavior is replaced, and only this test's child is killed.
	script := "#!/bin/sh\nprintf '%s' \"$$\" > " + quote(pidFile) + "\nexec " + quote(codec) + " \"$@\"\n"
	if err := os.WriteFile(wrapper, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("COMLINK_TEST_CODEC", wrapper)
	r := acceptanceStart(t)
	r.register(t, r.a)
	r.register(t, r.b)
	s, ephemeral, _ := r.dial(t)
	_, _, _ = r.answer(t, s, ephemeral)
	raw, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	child, err := os.FindProcess(pid)
	if err != nil {
		t.Fatal(err)
	}
	if err := child.Kill(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-r.gateway.Bridge.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("codec crash left the exchange running with lost or invalid call state")
	}
	t.Log("killing this test's real codec stops the BEAM exchange instead of silently restarting live-call state")
}
