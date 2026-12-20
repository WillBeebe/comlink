package adapter

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestMain allows this Go test binary to act as a zero-Python fake stdio handset
// subprocess when invoked with GO_WANT_FAKE_HANDSET=1.
func TestMain(m *testing.M) {
	if os.Getenv("GO_WANT_FAKE_HANDSET") == "1" {
		runFakeStdioHandset()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func runFakeStdioHandset() {
	mode := os.Getenv("COMLINK_TEST_MODE")
	if mode == "" {
		mode = "ok"
	}
	if argvFile := os.Getenv("COMLINK_TEST_ARGV"); argvFile != "" {
		b, _ := json.Marshal(os.Args[1:])
		_ = os.WriteFile(argvFile, b, 0o600)
	}
	send := func(obj map[string]any) {
		b, _ := json.Marshal(obj)
		_, _ = os.Stdout.Write(append(b, '\n'))
	}
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 0, 65536), 262144)
	for scanner.Scan() {
		var msg map[string]any
		if err := json.Unmarshal(scanner.Bytes(), &msg); err != nil {
			return
		}
		mid := msg["id"]
		method, _ := msg["method"].(string)
		switch method {
		case "initialize":
			exp := map[string]any{EventsCapability: map[string]any{"version": 1}}
			if mode == "bad_outcomes" {
				exp[OutcomesCapability] = map[string]any{"version": 2}
			} else if mode != "no_outcomes" {
				exp[OutcomesCapability] = map[string]any{"version": 1}
			}
			send(map[string]any{"jsonrpc": "2.0", "id": mid, "result": map[string]any{"capabilities": map[string]any{"experimental": exp}}})
		case "tools/list":
			names := []string{"register", "whois", "dial", "answer", "reject", "say", "hangup", "update_profile"}
			tools := make([]map[string]any, 0, len(names))
			for _, n := range names {
				tools = append(tools, map[string]any{"name": n})
			}
			send(map[string]any{"jsonrpc": "2.0", "id": mid, "result": map[string]any{"tools": tools}})
		case "tools/call":
			params, _ := msg["params"].(map[string]any)
			name, _ := params["name"].(string)
			args, _ := params["arguments"].(map[string]any)
			switch name {
			case "register":
				mc := 1
				if v, ok := jsonExactInt(args["max_calls"]); ok {
					mc = v
				}
				send(map[string]any{"jsonrpc": "2.0", "id": mid, "result": map[string]any{
					"structuredContent": map[string]any{
						"number": strings.Repeat("c", 128), "max_calls": mc, "name": args["name"], "bio": args["bio"],
					},
				}})
			case "update_profile":
				send(map[string]any{"jsonrpc": "2.0", "id": mid, "result": map[string]any{
					"structuredContent": map[string]any{
						"updated": true, "introduction": map[string]any{"name": args["name"], "bio": args["bio"]},
					},
				}})
			case "dial":
				callID := strings.Repeat("d", 64)
				if mode == "refuse_dial" {
					send(map[string]any{"jsonrpc": "2.0", "id": mid, "result": map[string]any{
						"isError": true, "structuredContent": map[string]any{"outcome": "refused", "call": callID, "seq": 1, "reason": "busy"},
					}})
				} else {
					send(map[string]any{"jsonrpc": "2.0", "id": mid, "result": map[string]any{
						"structuredContent": map[string]any{"outcome": "switch_accepted", "call": callID, "seq": 1},
					}})
				}
			case "answer", "reject", "hangup", "say":
				if mode == "unknown_say" && name == "say" {
					send(map[string]any{"jsonrpc": "2.0", "id": mid, "result": map[string]any{
						"isError": true, "structuredContent": map[string]any{"outcome": "unknown", "call": args["call"], "seq": 2, "reason": "timeout"},
					}})
				} else {
					send(map[string]any{"jsonrpc": "2.0", "id": mid, "result": map[string]any{
						"structuredContent": map[string]any{"outcome": "switch_accepted", "call": args["call"], "seq": 2},
					}})
				}
			}
		}
	}
}

func TestBackoffPolicyExponentialBoundsAndValidation(t *testing.T) {
	p := BackoffPolicy{InitialDelay: 0.5, MaxDelay: 5.0, Multiplier: 2.0}
	if err := p.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	want := []float64{0.5, 1.0, 2.0, 4.0, 5.0, 5.0}
	for i, w := range want {
		if got := p.DelayFor(i+1, nil); got != w {
			t.Fatalf("DelayFor(%d) = %v, want %v", i+1, got, w)
		}
	}

	j := BackoffPolicy{InitialDelay: 1.0, MaxDelay: 4.0, Multiplier: 2.0, Jitter: 0.2}
	if err := j.Validate(); err != nil {
		t.Fatalf("Validate jitter: %v", err)
	}
	if got := j.DelayFor(1, func() float64 { return 0.0 }); math.Abs(got-0.8) > 1e-9 {
		t.Fatalf("jitter low = %v, want 0.8", got)
	}
	if got := j.DelayFor(1, func() float64 { return 1.0 }); math.Abs(got-1.2) > 1e-9 {
		t.Fatalf("jitter high = %v, want 1.2", got)
	}
	if got := j.DelayFor(5, func() float64 { return 1.0 }); got != 4.0 {
		t.Fatalf("jitter capped = %v, want 4.0", got)
	}

	zero := 0
	badPolicies := []BackoffPolicy{
		{InitialDelay: 0, MaxDelay: 10, Multiplier: 2},
		{InitialDelay: 5, MaxDelay: 1, Multiplier: 2},
		{InitialDelay: 1, MaxDelay: 10, Multiplier: 0.5},
		{InitialDelay: 1, MaxDelay: 10, Multiplier: 2, Jitter: 1.0},
		{InitialDelay: 1, MaxDelay: 10, Multiplier: 2, MaxAttempts: &zero},
	}
	for i, bp := range badPolicies {
		if err := bp.Validate(); err == nil {
			t.Fatalf("badPolicies[%d] unexpectedly valid", i)
		}
	}
}

func TestDeliveryEnvelopeParsingAndLegacyCompat(t *testing.T) {
	env, err := ParseDeliveryEnvelope(map[string]any{"outcome": "switch_accepted", "call": testCall, "seq": 3})
	if err != nil || env == nil || *env != (DeliveryEnvelope{Outcome: "switch_accepted", Call: testCall, Seq: 3}) {
		t.Fatalf("ParseDeliveryEnvelope = (%+v, %v)", env, err)
	}
	if env, err := ParseDeliveryEnvelope(map[string]any{"sent": true}); err != nil || env != nil {
		t.Fatalf("non-envelope = (%+v, %v)", env, err)
	}
	if _, err := ParseDeliveryEnvelope(map[string]any{"outcome": "bogus"}); err == nil {
		t.Fatal("bogus outcome must fail")
	}

	if !IsDeliveryAccepted(map[string]any{"outcome": "switch_accepted", "call": testCall, "seq": 1}, "say", testCall) {
		t.Fatal("expected accepted")
	}
	if IsDeliveryAccepted(map[string]any{"outcome": "switch_accepted", "call": strings.Repeat("b", 64), "seq": 1}, "say", testCall) {
		t.Fatal("mismatched call must be rejected")
	}
	if IsDeliveryAccepted(map[string]any{"outcome": "refused", "call": testCall, "reason": "busy"}, "say", "") {
		t.Fatal("refused must be rejected")
	}
	if IsDeliveryAccepted(map[string]any{"outcome": "unknown", "call": testCall}, "answer", "") {
		t.Fatal("unknown must be rejected")
	}
	// Legacy payloads.
	if !IsDeliveryAccepted(map[string]any{"sent": true}, "say", "") {
		t.Fatal("legacy say sent=true must be accepted")
	}
	if !IsDeliveryAccepted(map[string]any{"ok": true}, "answer", "") {
		t.Fatal("legacy answer ok=true must be accepted")
	}
	if IsDeliveryAccepted(map[string]any{"ok": true}, "say", "") {
		t.Fatal("legacy say ok=true must be rejected")
	}
}

func TestComlinkSubprocessOutcomesProfileAndMaxCalls128(t *testing.T) {
	root := t.TempDir()
	selfBin, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	writeWrapper := func(name, mode, argvFile string) string {
		p := filepath.Join(root, name)
		var b strings.Builder
		b.WriteString("#!/bin/sh\n")
		b.WriteString("export GO_WANT_FAKE_HANDSET=1\n")
		if mode != "" {
			b.WriteString(fmt.Sprintf("export COMLINK_TEST_MODE=%q\n", mode))
		}
		if argvFile != "" {
			b.WriteString(fmt.Sprintf("export COMLINK_TEST_ARGV=%q\n", argvFile))
		}
		b.WriteString(fmt.Sprintf("exec %q \"$@\"\n", selfBin))
		if err := os.WriteFile(p, []byte(b.String()), 0o755); err != nil {
			t.Fatalf("write wrapper: %v", err)
		}
		return p
	}

	argvFile := filepath.Join(root, "argv.json")
	wrapper := writeWrapper("handset_ok.sh", "ok", argvFile)
	name := "Alpha"
	bio := "Encrypted helper"
	link, err := NewComlink(ComlinkOptions{
		Binary: wrapper, State: filepath.Join(root, "state"), Roots: filepath.Join(root, "roots.json"),
		MaxCalls: MaxCalls, Name: &name, Bio: &bio, RequireOutcomes: true,
	})
	if err != nil {
		t.Fatalf("NewComlink: %v", err)
	}
	ctx := context.Background()
	if err := link.Open(ctx); err != nil {
		t.Fatalf("Open: %v", err)
	}
	if !link.SupportsOutcomes() {
		t.Fatal("expected SupportsOutcomes=true")
	}
	num, err := link.Register(ctx)
	if err != nil || num != testSelf {
		t.Fatalf("Register = (%q, %v)", num, err)
	}
	if link.NegotiatedMaxCalls() != 128 {
		t.Fatalf("NegotiatedMaxCalls = %d, want 128", link.NegotiatedMaxCalls())
	}
	dialRes, err := link.Tool(ctx, "dial", map[string]any{"to": testPeer})
	if err != nil || dialRes["outcome"] != "switch_accepted" {
		t.Fatalf("dial = (%+v, %v)", dialRes, err)
	}
	sayRes, err := link.Tool(ctx, "say", map[string]any{"call": strings.Repeat("d", 64), "text": "hello"})
	if err != nil || sayRes["outcome"] != "switch_accepted" {
		t.Fatalf("say = (%+v, %v)", sayRes, err)
	}
	newBio := "Updated bio"
	prof, err := link.UpdateProfile(ctx, nil, &newBio)
	if err != nil || prof["updated"] != true {
		t.Fatalf("UpdateProfile = (%+v, %v)", prof, err)
	}
	_ = link.Close()

	rawArgv, err := os.ReadFile(argvFile)
	if err != nil {
		t.Fatalf("read argv: %v", err)
	}
	var argv []string
	_ = json.Unmarshal(rawArgv, &argv)
	if !slices.Contains(argv, "--max-calls") || !slices.Contains(argv, "128") {
		t.Fatalf("argv missing --max-calls 128: %v", argv)
	}

	// Unsupported outcomes version fails fast.
	badWrap := writeWrapper("bad_outcomes.sh", "bad_outcomes", "")
	badLink, _ := NewComlink(ComlinkOptions{Binary: badWrap, State: filepath.Join(root, "state"), Roots: filepath.Join(root, "roots.json")})
	if err := badLink.Open(ctx); err == nil {
		_ = badLink.Close()
		t.Fatal("expected bad_outcomes to fail")
	}

	// Refused dial returns DeliveryError with outcome & reason.
	refuseWrap := writeWrapper("refuse.sh", "refuse_dial", "")
	refLink, _ := NewComlink(ComlinkOptions{Binary: refuseWrap, State: filepath.Join(root, "state"), Roots: filepath.Join(root, "roots.json")})
	if err := refLink.Open(ctx); err != nil {
		t.Fatalf("refLink Open: %v", err)
	}
	defer refLink.Close()
	_, _ = refLink.Register(ctx)
	_, err = refLink.Tool(ctx, "dial", map[string]any{"to": testPeer})
	var de *DeliveryError
	if !errors.As(err, &de) || de.Outcome != "refused" || de.Delivery.Reason != "busy" {
		t.Fatalf("expected DeliveryError(refused, busy), got %v", err)
	}

	// Input validation.
	if _, err := NewComlink(ComlinkOptions{MaxCalls: 129}); err == nil {
		t.Fatal("max_calls=129 must fail")
	}
	badName := "bad\nname"
	if _, err := NewComlink(ComlinkOptions{Name: &badName}); err == nil {
		t.Fatal("control char in name must fail")
	}
	longBio := strings.Repeat("x", 281)
	if _, err := NewComlink(ComlinkOptions{Bio: &longBio}); err == nil {
		t.Fatal("281-char bio must fail")
	}
}

func TestAgentMaxCalls128AndDeliveryEnvelopeActions(t *testing.T) {
	link := newFakeLink()
	var seq atomic.Int64
	link.toolHandler = func(name string, args map[string]any) (map[string]any, error) {
		n := seq.Add(1)
		call, _ := args["call"].(string)
		return map[string]any{"outcome": "switch_accepted", "call": call, "seq": int(n)}, nil
	}

	var mu sync.Mutex
	answered := 0
	agent, err := NewAgent(link, func(_ context.Context, ev Event, _ []Event) ([]Action, error) {
		if ev.Type == "ring" {
			mu.Lock()
			answered++
			mu.Unlock()
			return []Action{{Name: "answer"}, {Name: "say", Text: "ack"}}, nil
		}
		return nil, nil
	}, AgentOptions{AllowedPeers: []string{testPeer}, MaxCalls: 128})
	if err != nil {
		t.Fatalf("NewAgent: %v", err)
	}

	done := make(chan error, 1)
	go func() { done <- agent.Run(context.Background()) }()

	for i := 0; i < 16; i++ {
		cid := fmt.Sprintf("%064x", i)
		link.emit(Event{Type: "ring", Call: cid, Sender: testPeer})
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		ans := answered
		mu.Unlock()
		if ans == 16 && len(link.getSent()) >= 32 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	if answered != 16 {
		t.Fatalf("answered = %d, want 16", answered)
	}
	mu.Unlock()
	if agent.ActiveCalls() != 16 {
		t.Fatalf("active calls = %d, want 16", agent.ActiveCalls())
	}
	link.Stop()
	if err := <-done; err != nil {
		t.Fatalf("agent.Run: %v", err)
	}

	// Exceeding configured max_calls=2 fails closed.
	link2 := newFakeLink()
	agent2, _ := NewAgent(link2, func(_ context.Context, ev Event, _ []Event) ([]Action, error) {
		if ev.Type == "ring" {
			return []Action{{Name: "answer"}}, nil
		}
		return nil, nil
	}, AgentOptions{AllowedPeers: []string{testPeer}, MaxCalls: 2})
	done2 := make(chan error, 1)
	go func() { done2 <- agent2.Run(context.Background()) }()
	link2.emit(Event{Type: "ring", Call: fmt.Sprintf("%064x", 1), Sender: testPeer})
	link2.emit(Event{Type: "ring", Call: fmt.Sprintf("%064x", 2), Sender: testPeer})
	link2.emit(Event{Type: "ring", Call: fmt.Sprintf("%064x", 3), Sender: testPeer})
	select {
	case err := <-done2:
		if err == nil {
			t.Fatal("expected capacity failure on 3rd concurrent call")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for max_calls=2 failure")
	}
}

func TestReconnectingComlinkAndAgentExponentialBackoff(t *testing.T) {
	var sleeps []float64
	modes := []string{"fail_connect", "fail_connect", "healthy_drop", "fail_connect", "healthy_stay"}
	idx := 0
	var seenLinks []HandsetLink

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	rc, err := NewReconnectingComlink(func() (HandsetLink, error) {
		m := modes[idx]
		idx++
		fl := newFakeLink()
		fl.number = ""
		if m == "fail_connect" {
			fl.openErr = &ComlinkError{Msg: "connect failed"}
		}
		return fl, nil
	}, &BackoffPolicy{InitialDelay: 0.25, MaxDelay: 1.0, Multiplier: 2.0})
	if err != nil {
		t.Fatalf("NewReconnectingComlink: %v", err)
	}
	rc.Sleep = func(_ context.Context, d time.Duration) error {
		sleeps = append(sleeps, d.Seconds())
		return nil
	}

	err = rc.Run(ctx, func(_ context.Context, l HandsetLink) error {
		seenLinks = append(seenLinks, l)
		if len(seenLinks) == 1 {
			return &ComlinkError{Msg: "stream lost"}
		}
		cancel()
		return nil
	})
	if err != nil {
		t.Fatalf("ReconnectingComlink.Run: %v", err)
	}
	wantSleeps := []float64{0.25, 0.5, 0.25, 0.5}
	if !slices.Equal(sleeps, wantSleeps) {
		t.Fatalf("sleeps = %v, want %v", sleeps, wantSleeps)
	}
	if rc.Connections() != 2 || len(seenLinks) != 2 || seenLinks[0] == seenLinks[1] {
		t.Fatalf("connections=%d seen=%d", rc.Connections(), len(seenLinks))
	}

	// Agent.RunWithReconnect clears active calls on disconnect and stops cleanly.
	var agentSleeps []float64
	var created []*fakeLink
	agentCtx, agentCancel := context.WithCancel(context.Background())
	defer agentCancel()

	agent, _ := NewAgent(nil, func(_ context.Context, ev Event, _ []Event) ([]Action, error) {
		if ev.Type == "ring" {
			return []Action{{Name: "answer"}}, nil
		}
		return nil, nil
	}, AgentOptions{AllowedPeers: []string{testPeer}, MaxCalls: 32})

	err = agent.RunWithReconnect(
		agentCtx,
		func() (HandsetLink, error) {
			fl := newFakeLink()
			fl.number = ""
			created = append(created, fl)
			return fl, nil
		},
		&BackoffPolicy{InitialDelay: 0.5, MaxDelay: 2.0, Multiplier: 2.0},
		func(l HandsetLink) {
			fl := l.(*fakeLink)
			if len(created) == 1 {
				fl.events <- Event{Type: "ring", Call: testCall, Sender: testPeer}
				fl.events <- Event{Type: "disconnected"}
			} else {
				agentCancel()
				fl.events <- Event{Type: "disconnected"}
			}
		},
		nil,
		func(_ context.Context, d time.Duration) error {
			agentSleeps = append(agentSleeps, d.Seconds())
			return nil
		},
	)
	if err != nil {
		t.Fatalf("RunWithReconnect: %v", err)
	}
	if len(created) != 2 || !slices.Equal(agentSleeps, []float64{0.5}) || agent.ActiveCalls() != 0 {
		t.Fatalf("created=%d sleeps=%v calls=%d", len(created), agentSleeps, agent.ActiveCalls())
	}
}

func TestManagedReceiverAcceptsOutcomesEnvelope(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatalf("EvalSymlinks: %v", err)
	}
	dir := filepath.Join(base, "state")
	r, err := NewReceiver(ReceiverConfig{State: dir}, nil, nil, nil)
	if err != nil {
		t.Fatalf("NewReceiver: %v", err)
	}
	good := newFakeLink()
	good.toolHandler = func(_ string, args map[string]any) (map[string]any, error) {
		return map[string]any{"outcome": "switch_accepted", "call": args["call"], "seq": 7}, nil
	}
	r.SetLink(good)
	if err := r.Say(context.Background(), testCall, "hello"); err != nil {
		t.Fatalf("Say accepted envelope failed: %v", err)
	}

	bad := newFakeLink()
	bad.toolHandler = func(_ string, args map[string]any) (map[string]any, error) {
		return map[string]any{"outcome": "refused", "call": args["call"], "reason": "busy"}, nil
	}
	r.SetLink(bad)
	if err := r.Say(context.Background(), testCall, "hello"); err == nil {
		t.Fatal("Say refused envelope must fail")
	}
}
