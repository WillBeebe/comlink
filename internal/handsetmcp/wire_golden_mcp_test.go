package handsetmcp_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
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

	"github.com/WillBeebe/comlink/delivery"
	"github.com/WillBeebe/comlink/handset"
	"github.com/WillBeebe/comlink/internal/handsetmcp"
	"github.com/WillBeebe/comlink/internal/handsettest"
	"github.com/WillBeebe/comlink/internal/nexumtools"
	"github.com/WillBeebe/nexum/v3/circuit"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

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
		serveDone <- handsetmcp.ServeTransportWithOptions(ctx, handset.Config{}, "https://example.invalid/mcp", "tok", "", st, handsetmcp.ServeOptions{Packs: []handsetmcp.ToolPack{nexumtools.New(nil)}}, profilePath)
	}()

	client := mcp.NewClient(&mcp.Implementation{Name: "wire-golden-client", Version: "1"}, &mcp.ClientOptions{
		Capabilities: handset.RuntimeCapabilities(),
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

	if gotVer := cs.InitializeResult().ServerInfo.Version; gotVer != handset.Version {
		t.Fatalf("ServerInfo.Version = %q, want %q", gotVer, handset.Version)
	}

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
		"handoff_verify",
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
	if len(want) != 32 {
		t.Fatalf("internal bug: len(want) = %d, want 32", len(want))
	}
	if !slices.Equal(got, want) {
		t.Fatalf("tools/list mismatch (got %d, want %d):\n got: %v\nwant: %v", len(got), len(want), got, want)
	}
}

func TestWireGoldenPacketAndEventTypes(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	mother, mpub := handsettest.DeterministicCircuitIdentity(t, "comlink/wire-golden/pkt-mother")
	roots := map[string]string{"mother00": base64.StdEncoding.EncodeToString(mpub.Signing)}
	ex := handsettest.NewMockExchange(roots)

	var pktMu sync.Mutex
	seenPackets := map[string]bool{}
	baseHandler := ex.Handler()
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
		events chan handset.LiveEvent
		number string
		done   chan struct{}
	}
	start := func(suffix string) ep {
		id, pub := handsettest.DeterministicCircuitIdentity(t, "comlink/wire-golden/pkt-"+suffix)
		num := "mother00" + strings.Repeat(suffix, 120)
		cred, err := circuit.Mint(mother, num, pub)
		if err != nil {
			t.Fatal(err)
		}
		cfg := handset.Config{Identity: id, Credential: cred, Roots: roots}
		profPath := filepath.Join(dir, suffix+".json")
		raw, _ := json.Marshal(cfg)
		if err := os.WriteFile(profPath, raw, 0600); err != nil {
			t.Fatal(err)
		}
		ct, st := mcp.NewInMemoryTransports()
		done := make(chan struct{})
		go func() {
			defer close(done)
			_ = handsetmcp.ServeTransportWithOptions(ctx, cfg, httpSrv.URL+"/mcp", "tok-"+suffix, "", st, handsetmcp.ServeOptions{Packs: []handsetmcp.ToolPack{nexumtools.New(nil)}}, profPath)
		}()
		events := make(chan handset.LiveEvent, 64)
		client := mcp.NewClient(&mcp.Implementation{Name: "wire-golden-" + suffix, Version: "1"}, &mcp.ClientOptions{
			Capabilities: handset.RuntimeCapabilities(),
		})
		cs, err := client.Connect(ctx, handsetmcp.NewLiveTestTransportForTest(ct, events), nil)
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
	waitEv := func(e ep, kind string) handset.LiveEvent {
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
				return handset.LiveEvent{}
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
	ex.SetRefuseNext(true)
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
