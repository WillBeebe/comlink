package exchange_test

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/WillBeebe/comlink/internal/authority"
	"github.com/WillBeebe/comlink/internal/exchange"
	"github.com/WillBeebe/comlink/internal/handset"
	"github.com/WillBeebe/nexum/v3/circuit"
)

// Exercises the same in-process API bound into the iOS framework, with real
// enrollment, OTP routing, signed key exchange and encrypted bidirectional text.
func TestNativeTrustAndMessaging(t *testing.T) {
	switchPath, codec := os.Getenv("COMLINK_TEST_SWITCH"), os.Getenv("COMLINK_TEST_CODEC")
	if switchPath == "" || codec == "" {
		t.Skip("real OTP switch and codec required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	server := httptest.NewUnstartedServer(nil)
	audience := "http://" + server.Listener.Addr().String() + "/mcp"
	issuer, _ := circuit.NewIdentity()
	dir := t.TempDir()
	authority, err := authority.Open(filepath.Join(dir, "state"), authority.Config{Issuer: issuer, Prefix: "native01", Audience: audience, MaxSubscribers: 10}, true)
	if err != nil {
		t.Fatal(err)
	}
	defer authority.Close()
	gateway, err := exchange.New(ctx, switchPath, codec, authority.Roots())
	if err != nil {
		t.Fatal(err)
	}
	defer gateway.Close()
	// Multiple independent handsets share loopback and enroll in the same millisecond.
	limits := exchange.DefaultPublicRateLimits()
	limits.InitializePeerRPS = 100
	limits.EnrollmentPeerRPS = 100
	server.Config.Handler, err = gateway.PublicHandlerWithLimits(authority, limits)
	if err != nil {
		t.Fatal(err)
	}
	server.Start()
	defer server.Close()
	roots := filepath.Join(dir, "roots.json")
	raw, _ := json.Marshal(authority.Roots())
	if err = os.WriteFile(roots, raw, 0600); err != nil {
		t.Fatal(err)
	}
	a := handset.NewNative(filepath.Join(dir, "a.json"), roots, audience)
	defer a.Close()
	b := handset.NewNative(filepath.Join(dir, "b.json"), roots, audience)
	defer b.Close()
	an, err := a.Open()
	if err != nil {
		t.Fatal(err)
	}
	bn, err := b.Open()
	if err != nil {
		t.Fatal(err)
	}
	await := func(p *handset.Native, kind string) map[string]string {
		t.Helper()
		for deadline := time.Now().Add(8 * time.Second); time.Now().Before(deadline); {
			raw, err := p.NextEvent()
			if err != nil {
				t.Fatal(err)
			}
			if raw == "" {
				continue
			}
			var e map[string]string
			if err = json.Unmarshal([]byte(raw), &e); err != nil {
				t.Fatal(err)
			}
			if e["type"] == kind {
				return e
			}
		}
		t.Fatalf("missing %s", kind)
		return nil
	}
	if _, err = a.Dial(bn); err == nil {
		t.Fatal("untrusted outgoing call accepted")
	}
	if err = a.SaveContact("Bob", bn, true); err != nil {
		t.Fatal(err)
	}
	if _, err = a.Dial(bn); err != nil {
		t.Fatal(err)
	}
	if err = a.Act("say", "too soon"); err == nil {
		t.Fatal("speech before consent")
	}
	ring := await(b, "ring")
	if ring["peer"] != an {
		t.Fatal("wrong authenticated caller")
	}
	if err = b.Act("answer", ""); err == nil {
		t.Fatal("answer before explicit trust")
	}
	if err = b.SaveContact("Alice", an, true); err != nil {
		t.Fatal(err)
	}
	if err = b.Act("answer", ""); err != nil {
		t.Fatal(err)
	}
	await(a, "answer")
	if err = a.Act("say", "hello Bob"); err != nil {
		t.Fatal(err)
	}
	if await(b, "say")["text"] != "hello Bob" {
		t.Fatal("message mismatch")
	}
	if err = b.Act("say", "hello Alice"); err != nil {
		t.Fatal(err)
	}
	if await(a, "say")["text"] != "hello Alice" {
		t.Fatal("reply mismatch")
	}
	if err = b.SaveContact("Alice", an, false); err != nil {
		t.Fatal(err)
	}
	if err = b.Act("say", "revoked"); err == nil {
		t.Fatal("revoked call remained usable")
	}
	b.Close()
	again, err := b.Open()
	if err != nil {
		t.Fatal(err)
	}
	if again != bn {
		t.Fatal("number changed")
	}
	contacts, err := b.Contacts()
	if err != nil {
		t.Fatal(err)
	}
	var saved []handset.Contact
	if json.Unmarshal([]byte(contacts), &saved) != nil || len(saved) != 1 || saved[0].CommunicationApproved {
		t.Fatal("revocation not durable")
	}
	a.Close()
	if _, err = a.Open(); err != nil {
		t.Fatal(err)
	}
	if _, err = a.Dial(bn); err != nil {
		t.Fatal(err)
	}
	// The saved block declines at the native boundary without surfacing a prompt.
	for i := 0; i < 3; i++ {
		raw, err := b.NextEvent()
		if err != nil {
			t.Fatal(err)
		}
		if raw != "" {
			var event map[string]string
			if json.Unmarshal([]byte(raw), &event) != nil || event["type"] != "closed" {
				t.Fatalf("blocked request surfaced: %s", raw)
			}
		}
	}
	await(a, "reject")
}
