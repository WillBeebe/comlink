package handsetmcp_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/WillBeebe/comlink/delivery"
	"github.com/WillBeebe/comlink/handset"
	"github.com/WillBeebe/comlink/internal/handsetmcp"
	"github.com/WillBeebe/comlink/internal/handsettest"
	"github.com/WillBeebe/comlink/internal/nexumtools"
	"github.com/WillBeebe/comlink/introduction"
	"github.com/WillBeebe/nexum/v3/circuit"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestMCPOutcomesIntroductionProfileAndAgreementParity(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	mother, err := circuit.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	mpub, _ := mother.Public()
	roots := map[string]string{"mother00": base64.StdEncoding.EncodeToString(mpub.Signing)}
	ex := handsettest.NewMockExchange(roots)
	httpSrv := httptest.NewServer(ex.Handler())
	defer httpSrv.Close()

	dir := t.TempDir()
	type ep struct {
		client  *mcp.ClientSession
		events  chan handset.LiveEvent
		number  string
		profile string
	}
	start := func(suffix string, evVer, outVer int) ep {
		id, _ := circuit.NewIdentity()
		pub, _ := id.Public()
		num := "mother00" + strings.Repeat(suffix, 120)
		cred, _ := circuit.Mint(mother, num, pub)
		cfg := handset.Config{Identity: id, Credential: cred, Roots: roots}
		profPath := filepath.Join(dir, suffix+".json")
		raw, _ := json.Marshal(cfg)
		if err := os.WriteFile(profPath, raw, 0600); err != nil {
			t.Fatal(err)
		}
		ct, st := mcp.NewInMemoryTransports()
		go func() {
			_ = handsetmcp.ServeTransportWithOptions(ctx, cfg, httpSrv.URL+"/mcp", "tok-"+suffix, "", st, handsetmcp.ServeOptions{
				MaxCalls: handset.MaxCallsLimit,
				Packs:    []handsetmcp.ToolPack{nexumtools.New(func() uint64 { return 2 })},
			}, profPath)
		}()
		events := make(chan handset.LiveEvent, 32)
		exp := map[string]any{handset.EventCapability: map[string]int{"version": evVer}}
		if outVer != 0 {
			exp[delivery.Capability] = map[string]int{"version": outVer}
		}
		client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, &mcp.ClientOptions{
			Capabilities: &mcp.ClientCapabilities{Experimental: exp},
		})
		cs, err := client.Connect(ctx, handsetmcp.NewLiveTestTransportForTest(ct, events), nil)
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
	waitEv := func(e ep, kind string) handset.LiveEvent {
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
				return handset.LiveEvent{}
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
	var savedCfg handset.Config
	if err != nil || json.Unmarshal(savedRaw, &savedCfg) != nil || savedCfg.Introduction == nil || *savedCfg.Introduction != whoisOut.Introduction {
		t.Fatalf("profile introduction not persisted locally: err=%v cfg=%+v", err, savedCfg.Introduction)
	}

	// Tampered introduction signature fails verification on whois.
	ex.SetTamperIntro(true)
	call(b, "whois", map[string]any{"number": a.number}, true)
	ex.SetTamperIntro(false)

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
	ex.SetRefuseNext(true)
	refusedRaw := call(a, "say", map[string]any{"call": callID, "text": "refused"}, true)
	var refusedEnv delivery.Envelope
	if err := json.Unmarshal(refusedRaw, &refusedEnv); err != nil || refusedEnv.Outcome != delivery.Refused {
		t.Fatalf("expected delivery.Refused, got %s (%v)", refusedRaw, err)
	}
	waitEv(a, "disconnected")
}
