package endpoint

import (
	"context"
	"encoding/base64"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/WillBeebe/comlink/internal/handsettest"
	"github.com/WillBeebe/comlink/introduction"
	"github.com/WillBeebe/nexum/v3/circuit"
)

func localPairFixture(t *testing.T) (Config, Config, Config) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "cl-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })

	mother, _ := circuit.NewIdentity()
	root, _ := mother.Public()
	makeCfg := func(label, peer string) Config {
		id, _ := circuit.NewIdentity()
		pub, _ := id.Public()
		cred, err := circuit.Mint(mother, "mother00"+strings.Repeat(label, 120), pub)
		if err != nil {
			t.Fatal(err)
		}
		return Config{Credential: cred, Identity: id, Roots: map[string]string{"mother00": base64.StdEncoding.EncodeToString(root.Signing)}, Local: &LocalConfig{Dir: dir, Peers: []string{"mother00" + strings.Repeat(peer, 120)}, Only: true}}
	}
	return makeCfg("a", "b"), makeCfg("b", "a"), makeCfg("c", "a")
}

func TestLocalPairedCircuit(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	a, b, c := localPairFixture(t)
	dir := a.Local.Dir
	events := make(chan Event, 32)
	start := func(cfg Config) *Phone {
		p, err := ConnectWithOptions(ctx, cfg, "invalid://no-network", "", "", func(e Event) { events <- e }, ConnectOptions{MaxCalls: 2})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(p.Close)
		return p
	}
	pa, pb, pc := start(a), start(b), start(c)

	if _, err := Connect(ctx, a, "", "", "", nil); err == nil {
		t.Fatal("duplicate listener")
	}
	if _, err := pc.Dial(ctx, a.Credential.Number); err == nil {
		t.Fatal("one-sided pair")
	}
	if _, err := pa.Whois(ctx, c.Credential.Number); err == nil {
		t.Fatal("unpaired discovery")
	}
	profile := introduction.Profile{Name: "Peer B"}
	if err := pb.UpdateIntroduction(ctx, profile); err != nil {
		t.Fatal(err)
	}
	result, err := pa.Whois(ctx, b.Credential.Number)
	if err != nil || result["introduction"] != profile {
		t.Fatal("discovery", err)
	}
	call, err := pa.Dial(ctx, b.Credential.Number)
	if err != nil {
		t.Fatal(err)
	}
	wait := func(kind, text string) {
		t.Helper()
		select {
		case e := <-events:
			if e.Type != kind || e.Text != text || e.Call != call {
				t.Fatalf("got %s, expected %s", e.Type, kind)
			}
		case <-ctx.Done():
			t.Fatal(kind, ctx.Err())
		}
	}
	wait("ring", "")
	pa.receive(Event{Type: "closed", Call: call}) // an exchange cannot terminate a local circuit
	act := func(p *Phone, kind, text string) {
		t.Helper()
		if err := p.Act(ctx, call, kind, text); err != nil {
			t.Fatal(kind, err)
		}
		wait(kind, text)
	}
	if err := pa.Act(ctx, call, "say", "too early"); err == nil {
		t.Fatal("unanswered speech")
	}
	act(pb, "answer", "")
	act(pa, "say", "request")
	act(pb, "say", "response")
	if err := pa.Act(ctx, call, "hangup", ""); err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for range 3 {
		select {
		case e := <-events:
			counts[e.Type]++
			if e.Type != "hangup" && e.Type != "closed" {
				t.Fatal(e.Type)
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	if counts["hangup"] != 1 || counts["closed"] != 2 {
		t.Fatal("terminal notifications", counts)
	}
	pb.Close()
	if _, err := pa.Dial(ctx, b.Credential.Number); err == nil {
		t.Fatal("absent peer")
	}
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := Connect(ctx, b, "", "", "", nil); err == nil {
		t.Fatal("unsafe socket directory")
	}
}

func TestLocalHybridRouting(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	a, b, c := localPairFixture(t)
	a.Local.Only = false
	b.Local.Only = false
	c.Local = nil
	server := handsettest.NewMockExchange(a.Roots)
	api := httptest.NewServer(server.Handler())
	t.Cleanup(api.Close)
	start := func(cfg Config) *Phone {
		p, err := ConnectWithOptions(ctx, cfg, api.URL+"/mcp", "", "", nil, ConnectOptions{MaxCalls: 2})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(p.Close)
		return p
	}
	pa, pb := start(a), start(b)
	start(c)
	local, err := pa.Dial(ctx, b.Credential.Number)
	if err != nil {
		t.Fatal(err)
	}
	remote, err := pa.Dial(ctx, c.Credential.Number)
	if err != nil {
		t.Fatal(err)
	}
	leaked := server.HasCall(local)
	routed := server.HasCall(remote)
	if leaked || !routed {
		t.Fatal("hybrid selected wrong route")
	}
	if err := pa.Act(ctx, local, "hangup", ""); err != nil {
		t.Fatal(err)
	}
	pb.Close()
	// B is still visible in the fixture's public directory even after its
	// socket closes. A must never discover it over the public route.
	if _, err := pa.Whois(ctx, b.Credential.Number); err == nil {
		t.Fatal("local lookup fell back to public")
	}
	if _, err := pa.Dial(ctx, b.Credential.Number); err == nil {
		t.Fatal("local dial fell back to public")
	}
}
