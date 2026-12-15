package handset

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/WillBeebe/comlink/internal/admission"
	"github.com/WillBeebe/comlink/internal/agreement"
	"github.com/WillBeebe/comlink/internal/delivery"
	"github.com/WillBeebe/comlink/internal/introduction"
	"github.com/WillBeebe/nexum/v3/circuit"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func deterministicCircuitIdentity(t *testing.T, label string) (circuit.Identity, circuit.Public) {
	t.Helper()
	signSeed := sha256.Sum256([]byte(label + "/signing"))
	encSeed := sha256.Sum256([]byte(label + "/encryption"))
	encKey, err := ecdh.X25519().NewPrivateKey(encSeed[:])
	if err != nil {
		t.Fatalf("NewPrivateKey(%s): %v", label, err)
	}
	id := circuit.Identity{
		Signing:    ed25519.NewKeyFromSeed(signSeed[:]),
		Encryption: encKey.Bytes(),
	}
	pub, err := id.Public()
	if err != nil {
		t.Fatalf("Public(%s): %v", label, err)
	}
	return id, pub
}

func TestWireGoldenDomainPrefixesAndActionCards(t *testing.T) {
	// 1. Exported canonical domain prefixes & action-card / chunk wire prefixes.
	//    (The unexported agreement constants live in internal/agreement/wire_golden_test.go;
	//    the unexported comlink/owner-permit/v1 prefix lives in internal/ownership/wire_golden_test.go.)
	checks := []struct {
		name string
		got  string
		want string
	}{
		{"admission.DomainPrefix", admission.DomainPrefix, "comlink/admission/v1/"},
		{"handset.AdmissionDomainPrefix", AdmissionDomainPrefix, "comlink/admission/v1/"},
		{"introduction.DomainPrefix", introduction.DomainPrefix, "comlink/introduction/v1"},
		{"handset.IntroductionDomainPrefix", IntroductionDomainPrefix, "comlink/introduction/v1"},
		{"ActionCardReplySignDomain", ActionCardReplySignDomain, "comlink/action-card-reply/v1"},
		{"ActionCardWirePrefix", ActionCardWirePrefix, "comlink-action-card-v1\n"},
		{"ActionCardReplyWirePrefix", ActionCardReplyWirePrefix, "comlink-action-card-reply-v1\n"},
		{"ActionCardSchema", ActionCardSchema, "comlink.action_card/v1"},
		{"ActionCardReplySchema", ActionCardReplySchema, "comlink.action_card_reply/v1"},
		{"agreement.ChunkMagic", agreement.ChunkMagic, "comlink-agree-chunk-v1\n"},
		{"EventCapability", EventCapability, "comlink.fyi/events"},
		{"EventNotification", EventNotification, "notifications/comlink.fyi/event"},
		{"delivery.Capability", delivery.Capability, "comlink.fyi/outcomes"},
	}
	for _, tc := range checks {
		if tc.got != tc.want {
			t.Errorf("%s = %q, want %q", tc.name, tc.got, tc.want)
		}
	}
	if EventVersion != 1 || delivery.Version != 1 {
		t.Errorf("versions = (%d, %d), want (1, 1)", EventVersion, delivery.Version)
	}

	// Verify admission.Wire prepends "comlink/admission/v1/<domain>\x00".
	if got := admission.Wire("challenge", map[string]string{"id": "1"}); !bytes.HasPrefix(got, []byte("comlink/admission/v1/challenge\x00")) {
		t.Fatalf("admission.Wire prefix = %q, want comlink/admission/v1/challenge\\x00", got)
	}

	// Verify introduction.Sign signs "comlink/introduction/v1\x00" + canonical JSON.
	id, pub := deterministicCircuitIdentity(t, "comlink/wire-golden/handset")
	num := "mother00" + strings.Repeat("a", 120)
	prof := introduction.Profile{Name: "Alice", Bio: "Wire golden"}
	signedIntro, err := introduction.Sign(id, num, "sess-1", prof)
	if err != nil {
		t.Fatalf("introduction.Sign: %v", err)
	}
	introBody, err := json.Marshal(struct {
		Number  string               `json:"number"`
		Session string               `json:"session"`
		Profile introduction.Profile `json:"profile"`
	}{num, "sess-1", prof})
	if err != nil {
		t.Fatal(err)
	}
	wantIntroWire := append([]byte("comlink/introduction/v1\x00"), introBody...)
	if !ed25519.Verify(pub.Signing, wantIntroWire, signedIntro.Signature) {
		t.Fatal("introduction.Sign did not verify under canonical comlink/introduction/v1 domain")
	}
	if ed25519.Verify(pub.Signing, append([]byte("github.com/WillBeebe/comlink/introduction/v1\x00"), introBody...), signedIntro.Signature) {
		t.Fatal("introduction.Sign unexpectedly verified under legacy domain")
	}

	// Verify ActionCard and ActionCardReply wire prefixes and signingBytes domain.
	card := ActionCard{
		Schema:  ActionCardSchema,
		ID:      "card-1",
		Kind:    "approval",
		Title:   "Approve deploy",
		Summary: "Check wire prefix",
		Actions: []ActionOption{{ID: "yes", Label: "Yes", Style: "primary"}},
		Nonce:   "nonce-1",
	}
	cardWire, err := card.MarshalWire()
	if err != nil {
		t.Fatal(err)
	}
	if parsed, isCard, err := ParseActionCardWire("comlink-action-card-v1\n" + cardWire); err != nil || !isCard || parsed.ID != card.ID {
		t.Fatalf("ParseActionCardWire: isCard=%v err=%v parsed=%+v", isCard, err, parsed)
	}
	reply, err := SignActionCardReply(id, ActionCardReply{
		CardID:   "card-1",
		ActionID: "yes",
		Nonce:    "nonce-1",
		SignedAt: time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(reply.signingBytes(), []byte("comlink/action-card-reply/v1\x00")) {
		t.Fatalf("ActionCardReply.signingBytes() prefix = %q", reply.signingBytes()[:min(len(reply.signingBytes()), 40)])
	}
	if !ed25519.Verify(pub.Signing, reply.signingBytes(), reply.Signature) {
		t.Fatal("ActionCardReply signature failed verification")
	}
	replyJSON, err := reply.MarshalJSONBounded()
	if err != nil {
		t.Fatal(err)
	}
	if parsed, isReply, err := ParseActionCardReplyWire("comlink-action-card-reply-v1\n" + string(replyJSON)); err != nil || !isReply || parsed.CardID != reply.CardID {
		t.Fatalf("ParseActionCardReplyWire: isReply=%v err=%v", isReply, err)
	}
}

type tapConn struct {
	net.Conn
	mu    sync.Mutex
	lines []string
}

func (c *tapConn) Write(p []byte) (int, error) {
	sc := bufio.NewScanner(bytes.NewReader(p))
	c.mu.Lock()
	for sc.Scan() {
		c.lines = append(c.lines, sc.Text())
	}
	c.mu.Unlock()
	return c.Conn.Write(p)
}

func TestWireGoldenLocalEpochDomain(t *testing.T) {
	// Exercise Phone.handshake directly to pin the unexported "comlink/local/v1/"
	// prefix in internal/handset/local.go.
	mother, mpub := deterministicCircuitIdentity(t, "comlink/wire-golden/mother")
	roots := map[string]string{"mother00": base64.StdEncoding.EncodeToString(mpub.Signing)}

	aID, aPub := deterministicCircuitIdentity(t, "comlink/wire-golden/local-a")
	bID, bPub := deterministicCircuitIdentity(t, "comlink/wire-golden/local-b")
	aNum := "mother00" + strings.Repeat("a", 120)
	bNum := "mother00" + strings.Repeat("b", 120)
	aCred, err := circuit.Mint(mother, aNum, aPub)
	if err != nil {
		t.Fatal(err)
	}
	bCred, err := circuit.Mint(mother, bNum, bPub)
	if err != nil {
		t.Fatal(err)
	}

	pa := &Phone{
		Config: Config{Identity: aID, Credential: aCred, Roots: roots},
		local:  &localService{peers: map[string]bool{bNum: true}},
	}
	pb := &Phone{
		Config: Config{Identity: bID, Credential: bCred, Roots: roots},
		local:  &localService{peers: map[string]bool{aNum: true}},
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	acceptCh := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		acceptCh <- c
	}()
	rawA, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	rawB := <-acceptCh
	if rawB == nil {
		rawA.Close()
		t.Fatal("accept returned nil")
	}
	tapA := &tapConn{Conn: rawA}
	tapB := &tapConn{Conn: rawB}
	defer tapA.Close()
	defer tapB.Close()

	type hsRes struct {
		link *localLink
		err  error
	}
	chB := make(chan hsRes, 1)
	go func() {
		l, e := pb.handshake(tapB, "")
		chB <- hsRes{l, e}
	}()
	linkA, errA := pa.handshake(tapA, bNum)
	resB := <-chB
	if errA != nil || resB.err != nil {
		t.Fatalf("handshake failed: a=%v b=%v", errA, resB.err)
	}
	if linkA.epoch != resB.link.epoch {
		t.Fatalf("epoch mismatch: a=%s b=%s", linkA.epoch, resB.link.epoch)
	}

	tapA.mu.Lock()
	callerHelloRaw := tapA.lines[0]
	tapA.mu.Unlock()
	tapB.mu.Lock()
	calleeHelloRaw := tapB.lines[0]
	tapB.mu.Unlock()

	var callerHello, calleeHello hello
	if err := json.Unmarshal([]byte(callerHelloRaw), &callerHello); err != nil {
		t.Fatalf("unmarshal caller hello: %v", err)
	}
	if err := json.Unmarshal([]byte(calleeHelloRaw), &calleeHello); err != nil {
		t.Fatalf("unmarshal callee hello: %v", err)
	}
	transcript, err := json.Marshal([2]hello{callerHello, calleeHello})
	if err != nil {
		t.Fatal(err)
	}
	wantEpoch := circuit.SessionEpoch("comlink/local/v1/" + string(transcript))
	if linkA.epoch != wantEpoch {
		t.Fatalf("local link epoch = %s, want %s (prefix comlink/local/v1/)", linkA.epoch, wantEpoch)
	}
	legacyEpoch := circuit.SessionEpoch("github.com/WillBeebe/comlink/local/v1/" + string(transcript))
	if linkA.epoch == legacyEpoch {
		t.Fatal("local link epoch unexpectedly matched legacy prefix")
	}
}

func TestWireGoldenMCPToolsList(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	dir := t.TempDir()
	profilePath := filepath.Join(dir, "profile.json")
	if err := os.WriteFile(profilePath, []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}

	ct, st := mcp.NewInMemoryTransports()
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- ServeTransportWithHeight(ctx, Config{}, "https://example.invalid/mcp", "tok", "", st, nil, profilePath)
	}()

	client := mcp.NewClient(&mcp.Implementation{Name: "wire-golden-client", Version: "1"}, &mcp.ClientOptions{
		Capabilities: RuntimeCapabilities(),
	})
	cs, err := client.Connect(ctx, ct, nil)
	if err != nil {
		t.Fatalf("client.Connect: %v", err)
	}
	defer func() {
		_ = cs.Close()
		cancel()
		<-serveDone
	}()

	var got []string
	var cursor string
	for {
		var params *mcp.ListToolsParams
		if cursor != "" {
			params = &mcp.ListToolsParams{Cursor: cursor}
		}
		res, err := cs.ListTools(ctx, params)
		if err != nil {
			t.Fatalf("tools/list: %v", err)
		}
		for _, tool := range res.Tools {
			got = append(got, tool.Name)
		}
		if res.NextCursor == "" {
			break
		}
		cursor = res.NextCursor
	}
	sort.Strings(got)

	want := []string{
		"accord_apply",
		"accord_open",
		"accord_view",
		"agreement_apply",
		"agreement_broadcast",
		"agreement_open",
		"agreement_reconcile",
		"agreement_view",
		"answer",
		"causal_sod_verify",
		"contacts_list",
		"contacts_remove",
		"contacts_save",
		"dial",
		"handoff_send",
		"hangup",
		"my_number",
		"register",
		"reject",
		"say",
		"streaming_report_verify",
		"twophase_attest",
		"twophase_freeze",
		"twophase_open",
		"twophase_propose",
		"twophase_tally",
		"twophase_threshold_partial",
		"twophase_view",
		"twophase_vote",
		"update_profile",
		"whois",
	}
	if len(want) != 31 {
		t.Fatalf("internal bug: len(want) = %d, want 31", len(want))
	}
	if !slices.Equal(got, want) {
		t.Fatalf("tools/list mismatch (got %d, want %d):\n got: %v\nwant: %v", len(got), len(want), got, want)
	}
}

func TestWireGoldenPacketAndEventTypes(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	mother, mpub := deterministicCircuitIdentity(t, "comlink/wire-golden/pkt-mother")
	roots := map[string]string{"mother00": base64.StdEncoding.EncodeToString(mpub.Signing)}
	ex := newMockExchange(roots)

	var pktMu sync.Mutex
	seenPackets := map[string]bool{}
	baseHandler := ex.handler()
	wrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			body, err := io.ReadAll(r.Body)
			if err == nil {
				r.Body = io.NopCloser(bytes.NewReader(body))
				var rpc struct {
					Method string `json:"method"`
					Params struct {
						Arguments struct {
							Packet struct {
								Type string `json:"type"`
							} `json:"packet"`
						} `json:"arguments"`
					} `json:"params"`
				}
				if json.Unmarshal(body, &rpc) == nil && rpc.Method == "tools/call" && rpc.Params.Arguments.Packet.Type != "" {
					pktMu.Lock()
					seenPackets[rpc.Params.Arguments.Packet.Type] = true
					pktMu.Unlock()
				}
			}
		}
		baseHandler.ServeHTTP(w, r)
	})
	httpSrv := httptest.NewServer(wrapped)
	defer func() {
		httpSrv.CloseClientConnections()
		httpSrv.Close()
	}()

	dir := t.TempDir()
	type ep struct {
		client *mcp.ClientSession
		events chan LiveEvent
		number string
		done   chan struct{}
	}
	start := func(suffix string) ep {
		id, pub := deterministicCircuitIdentity(t, "comlink/wire-golden/pkt-"+suffix)
		num := "mother00" + strings.Repeat(suffix, 120)
		cred, err := circuit.Mint(mother, num, pub)
		if err != nil {
			t.Fatal(err)
		}
		cfg := Config{Identity: id, Credential: cred, Roots: roots}
		profPath := filepath.Join(dir, suffix+".json")
		raw, _ := json.Marshal(cfg)
		if err := os.WriteFile(profPath, raw, 0600); err != nil {
			t.Fatal(err)
		}
		ct, st := mcp.NewInMemoryTransports()
		done := make(chan struct{})
		go func() {
			defer close(done)
			_ = ServeTransportWithHeight(ctx, cfg, httpSrv.URL+"/mcp", "tok-"+suffix, "", st, nil, profPath)
		}()
		events := make(chan LiveEvent, 64)
		client := mcp.NewClient(&mcp.Implementation{Name: "wire-golden-" + suffix, Version: "1"}, &mcp.ClientOptions{
			Capabilities: RuntimeCapabilities(),
		})
		cs, err := client.Connect(ctx, liveTestTransport{Transport: ct, events: events}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return ep{client: cs, events: events, number: num, done: done}
	}

	a := start("a")
	b := start("b")
	defer func() {
		_ = a.client.Close()
		_ = b.client.Close()
		cancel()
		<-a.done
		<-b.done
	}()

	callTool := func(e ep, name string, args any, wantErr bool) json.RawMessage {
		t.Helper()
		res, err := e.client.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
		if err != nil {
			t.Fatalf("%s rpc err: %v", name, err)
		}
		if res.IsError != wantErr {
			raw, _ := json.Marshal(res.Content)
			t.Fatalf("%s isError=%v want=%v content=%s", name, res.IsError, wantErr, raw)
		}
		raw, _ := json.Marshal(res.StructuredContent)
		return raw
	}
	seenEvents := map[string]bool{}
	waitEv := func(e ep, kind string) LiveEvent {
		t.Helper()
		timer := time.NewTimer(5 * time.Second)
		defer timer.Stop()
		for {
			select {
			case ev := <-e.events:
				seenEvents[ev.Type] = true
				if ev.Type == kind {
					return ev
				}
			case <-timer.C:
				t.Fatalf("timed out waiting for event %q", kind)
				return LiveEvent{}
			}
		}
	}

	callTool(a, "register", map[string]any{}, false)
	callTool(b, "register", map[string]any{}, false)

	// Call 1: dial -> ring, answer, say, agree -> agreement, hangup.
	var d1 delivery.Envelope
	if err := json.Unmarshal(callTool(a, "dial", map[string]any{"to": b.number}, false), &d1); err != nil {
		t.Fatal(err)
	}
	waitEv(b, "ring")
	callTool(b, "answer", map[string]any{"call": d1.Call}, false)
	waitEv(a, "answer")
	callTool(a, "say", map[string]any{"call": d1.Call, "text": "hello"}, false)
	waitEv(b, "say")
	callTool(a, "agreement_open", map[string]any{
		"call": d1.Call, "purpose": "p", "outcome": "o", "scope": "s", "nonce": "wg-pkt-1",
	}, false)
	waitEv(b, "agreement")
	callTool(a, "hangup", map[string]any{"call": d1.Call}, false)
	waitEv(b, "hangup")

	// Call 2: dial -> ring, reject.
	var d2 delivery.Envelope
	if err := json.Unmarshal(callTool(a, "dial", map[string]any{"to": b.number}, false), &d2); err != nil {
		t.Fatal(err)
	}
	waitEv(b, "ring")
	callTool(b, "reject", map[string]any{"call": d2.Call}, false)
	waitEv(a, "reject")

	// Call 3: dial -> ring, fail next submission on A to emit closed + disconnected.
	var d3 delivery.Envelope
	if err := json.Unmarshal(callTool(a, "dial", map[string]any{"to": b.number}, false), &d3); err != nil {
		t.Fatal(err)
	}
	waitEv(b, "ring")
	ex.refuseNext.Store(true)
	callTool(a, "hangup", map[string]any{"call": d3.Call}, true)
	waitEv(a, "closed")
	waitEv(a, "disconnected")

	pktMu.Lock()
	gotPackets := make([]string, 0, len(seenPackets))
	for k := range seenPackets {
		gotPackets = append(gotPackets, k)
	}
	pktMu.Unlock()
	sort.Strings(gotPackets)
	wantPackets := []string{"agree", "answer", "dial", "hangup", "reject", "say"}
	if !slices.Equal(gotPackets, wantPackets) {
		t.Fatalf("packet types mismatch:\n got: %v\nwant: %v", gotPackets, wantPackets)
	}
	rig := newReceiveRig(t)
	if err := rig.caller.Act(ctx, rig.state.ID, "unknown-packet-type", ""); err == nil {
		t.Fatal("Phone.Act unexpectedly accepted unknown packet type")
	}

	gotEvents := make([]string, 0, len(seenEvents))
	for k := range seenEvents {
		gotEvents = append(gotEvents, k)
	}
	sort.Strings(gotEvents)
	wantEvents := []string{"agreement", "answer", "closed", "disconnected", "hangup", "reject", "ring", "say"}
	if !slices.Equal(gotEvents, wantEvents) {
		t.Fatalf("event types mismatch:\n got: %v\nwant: %v", gotEvents, wantEvents)
	}
}
