package handset_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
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

	"github.com/WillBeebe/comlink/internal/admission"
	"github.com/WillBeebe/comlink/internal/authority"
	"github.com/WillBeebe/comlink/internal/exchange"
	"github.com/WillBeebe/comlink/internal/handset"
	"github.com/WillBeebe/nexum/v3/circuit"
)

// TestTransientRuntimeCircuit exercises the actual runtime subprocesses,
// stdio MCP handsets and OTP switch. Only inference is synthetic: this proves
// adapter wiring and transient behavior, not an external-model evaluation.
func TestTransientRuntimeCircuit(t *testing.T) {
	testTransientRuntimeCircuit(t, false)
}

// The same standalone event client must also work with owner-enrolled profiles
// and individually issued access. No shared pilot token is supplied in this mode.
func TestPublicTransientRuntimeCircuit(t *testing.T) {
	testTransientRuntimeCircuit(t, true)
}

func testTransientRuntimeCircuit(t *testing.T, selfService bool) {
	t.Helper()
	binary, switchPath, runtime := os.Getenv("COMLINK_TEST_CODEC"), os.Getenv("COMLINK_TEST_SWITCH"), os.Getenv("COMLINK_TEST_RUNTIME")
	if binary == "" || switchPath == "" || runtime == "" {
		t.Skip("COMLINK_TEST_CODEC, COMLINK_TEST_SWITCH and COMLINK_TEST_RUNTIME required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	dir := t.TempDir()
	relay := httptest.NewUnstartedServer(nil)
	t.Cleanup(relay.Close)
	audience := "http://" + relay.Listener.Addr().String() + "/mcp"
	mother, _ := circuit.NewIdentity()
	public, _ := mother.Public()
	roots := map[string]string{"pilot001": base64.StdEncoding.EncodeToString(public.Signing)}
	var authStore *authority.Authority
	if selfService {
		var err error
		authStore, err = authority.Open(filepath.Join(dir, "admission"), authority.Config{
			Issuer: mother, Prefix: "pilot001", Audience: audience, MaxSubscribers: 2,
		}, true)
		if err != nil {
			t.Fatal(err)
		}
		defer authStore.Close()
	}
	g, err := exchange.New(ctx, switchPath, binary, roots)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	token := circuit.RandomID()
	challenge := "synthetic-" + circuit.RandomID()
	wantReply := strings.ToUpper(challenge)
	reverseChallenge := "callback-" + circuit.RandomID()
	wantReverseReply := strings.ToUpper(reverseChallenge)
	hungup := make(chan struct{}, 2)
	gateway := g.Handler(token)
	if selfService {
		gateway = g.PublicHandler(authStore)
	}
	relay.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var tool string
		if r.Method == http.MethodPost {
			raw, _ := io.ReadAll(io.LimitReader(r.Body, 160*1024+1))
			if bytes.Contains(raw, []byte(challenge)) || bytes.Contains(raw, []byte(wantReply)) || bytes.Contains(raw, []byte(reverseChallenge)) || bytes.Contains(raw, []byte(wantReverseReply)) {
				t.Error("plaintext reached the exchange wire")
			}
			var frame struct {
				Params struct{ Name string } `json:"params"`
			}
			_ = json.Unmarshal(raw, &frame)
			tool = frame.Params.Name
			r.Body = io.NopCloser(bytes.NewReader(raw))
		}
		gateway.ServeHTTP(w, r)
		if tool == "hangup" {
			select {
			case hungup <- struct{}{}:
			default:
			}
		}
	})
	relay.Start()
	numbers := map[string]string{"a": "pilot001" + strings.Repeat("a", 120), "b": "pilot001" + strings.Repeat("b", 120)}
	rootFile := filepath.Join(dir, "roots.json")
	if selfService {
		raw, _ := json.Marshal(roots)
		if err := os.WriteFile(rootFile, raw, 0600); err != nil {
			t.Fatal(err)
		}
		profiles := map[string]handset.Config{}
		for _, actor := range []string{"a", "b"} {
			cfg, _, err := handset.Enroll(ctx, filepath.Join(dir, actor+"-handset.json"), rootFile, audience, "")
			if err != nil {
				t.Fatal("public runtime enrollment failed", err)
			}
			profiles[actor], numbers[actor] = cfg, cfg.Credential.Number
			time.Sleep(1100 * time.Millisecond)
		}
		if numbers["a"] == numbers["b"] {
			t.Fatal("public runtime numbers are not distinct")
		}
		for _, actor := range []string{"a", "b"} {
			other := "a"
			if actor == "a" {
				other = "b"
			}
			cfg := profiles[actor]
			policy := &admission.CallPolicy{Incoming: true, Allowed: []string{numbers[other]}, Blocked: []string{}}
			if _, err := handset.EnrollmentOperation(ctx, cfg, audience, "", "policy", cfg.SubscriberID, policy); err != nil {
				t.Fatal("public runtime owner policy failed", err)
			}
			time.Sleep(1100 * time.Millisecond)
		}
	}
	var modelMu sync.Mutex
	steps := map[string]int{}
	verified := false
	reverseVerified := false
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/comlink/turn" {
			http.NotFound(w, r)
			return
		}
		actor := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer fake-test-")
		if actor != "a" && actor != "b" {
			http.Error(w, "test principal denied", 401)
			return
		}
		var request struct {
			Messages []struct{ Role, Content string } `json:"messages"`
			Tools    []string                         `json:"tools"`
		}
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 65536)).Decode(&request) != nil {
			http.Error(w, "invalid test request", 400)
			return
		}
		var event struct {
			Event string `json:"event"`
			Call  string `json:"call"`
			Peer  string `json:"peer"`
			Text  string `json:"untrusted_peer_text"`
		}
		for _, message := range request.Messages {
			var next struct {
				Event string `json:"event"`
				Call  string `json:"call"`
				Peer  string `json:"peer"`
				Text  string `json:"untrusted_peer_text"`
			}
			if json.Unmarshal([]byte(message.Content), &next) == nil && next.Event != "" {
				event = next
			}
		}
		modelMu.Lock()
		defer modelMu.Unlock()
		steps[actor]++
		name := ""
		args := map[string]string{}
		switch {
		case actor == "a" && steps[actor] == 1:
			name, args = "dial", map[string]string{"to": numbers["b"]}
		case actor == "a" && steps[actor] == 2:
			if event.Event != "answer" {
				t.Error("caller model did not receive answer")
			}
			name, args = "say", map[string]string{"call": event.Call, "text": challenge}
		case actor == "a" && steps[actor] == 3:
			verified = event.Event == "say" && event.Text == wantReply
			if !verified {
				t.Error("dependent encrypted reply did not reach caller model")
			}
			name, args = "hangup", map[string]string{"call": event.Call}
		case actor == "b" && steps[actor] == 1:
			if event.Event != "ring" {
				t.Error("idle receiver model did not receive ring")
			}
			name, args = "answer", map[string]string{"call": event.Call}
		case actor == "b" && steps[actor] == 2:
			// Wait for the peer's fresh challenge after explicitly answering.
		case actor == "b" && steps[actor] == 3:
			if event.Event != "say" || event.Text != challenge {
				t.Error("receiver model did not receive challenge")
			}
			name, args = "say", map[string]string{"call": event.Call, "text": strings.ToUpper(event.Text)}
		case actor == "b" && steps[actor] == 4:
			if event.Event != "outgoing" || strings.Contains(request.Messages[0].Content, challenge) {
				t.Error("callback did not start with fresh context")
			}
			name, args = "dial", map[string]string{"to": numbers["a"]}
		case actor == "b" && steps[actor] == 5:
			if event.Event != "answer" {
				t.Error("callback caller did not receive answer")
			}
			name, args = "say", map[string]string{"call": event.Call, "text": reverseChallenge}
		case actor == "b" && steps[actor] == 6:
			reverseVerified = event.Event == "say" && event.Text == wantReverseReply
			if !reverseVerified {
				t.Error("dependent callback reply did not arrive")
			}
			name, args = "hangup", map[string]string{"call": event.Call}
		case actor == "a" && steps[actor] == 4:
			if event.Event != "ring" {
				t.Error("original caller did not receive callback ring")
			}
			name, args = "answer", map[string]string{"call": event.Call}
		case actor == "a" && steps[actor] == 5:
			// Wait for the callback's independent challenge.
		case actor == "a" && steps[actor] == 6:
			if event.Event != "say" || event.Text != reverseChallenge {
				t.Error("callback receiver missed challenge")
			}
			name, args = "say", map[string]string{"call": event.Call, "text": strings.ToUpper(event.Text)}
		default:
			t.Error("unexpected synthetic inference turn")
			http.Error(w, "unexpected test turn", 400)
			return
		}
		out := map[string]any{"text": "waiting", "tool_calls": []any{}, "cost_usd": 0.001, "stop_reason": "stop"}
		if name != "" {
			out["text"] = ""
			out["stop_reason"] = "tool_calls"
			out["tool_calls"] = []any{map[string]any{"name": name, "arguments": args}}
		}
		_ = json.NewEncoder(w).Encode(out)
	}))
	defer model.Close()
	_, portText, _ := net.SplitHostPort(model.Listener.Addr().String())
	port, _ := strconv.Atoi(portText)
	write := func(path string, value any) {
		t.Helper()
		raw, _ := json.Marshal(value)
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	tokenFile := filepath.Join(dir, "relay-token")
	if !selfService {
		if err := os.WriteFile(tokenFile, []byte(token), 0600); err != nil {
			t.Fatal(err)
		}
	}
	type process struct {
		cancel context.CancelFunc
		done   <-chan error
		output *bytes.Buffer
	}
	var processes []process
	stop := func() {
		for _, p := range processes {
			p.cancel()
		}
		for _, p := range processes {
			select {
			case <-p.done:
			case <-time.After(5 * time.Second):
				t.Error("transient runtime failed to stop")
			}
			if strings.Contains(p.output.String(), challenge) || strings.Contains(p.output.String(), wantReply) || strings.Contains(p.output.String(), reverseChallenge) || strings.Contains(p.output.String(), wantReverseReply) {
				t.Error("speech reached runtime diagnostics")
			}
		}
		processes = nil
	}
	defer stop()
	start := func(actor string, initiate bool) {
		t.Helper()
		profile := filepath.Join(dir, actor+"-handset.json")
		handsetArgs := []string{"mcp", "--file", profile, "--token-file", tokenFile, "--endpoint", audience}
		if selfService {
			handsetArgs = []string{"mcp", "--enroll", "--file", profile, "--roots", rootFile, "--endpoint", audience}
		} else {
			identity, _ := circuit.NewIdentity()
			owner, _ := identity.Public()
			credential, _ := circuit.Mint(mother, numbers[actor], owner)
			write(profile, handset.Config{Identity: identity, Credential: credential, Roots: roots})
		}
		keyFile := filepath.Join(dir, actor+"-bot-key")
		if err := os.WriteFile(keyFile, []byte("fake-test-"+actor), 0600); err != nil {
			t.Fatal(err)
		}
		other := "a"
		if actor == "a" {
			other = "b"
		}
		cfg := map[string]any{"runtime_port": port, "bot_key_file": keyFile, "handset": binary, "handset_args": handsetArgs, "incoming": true, "allowed_peers": []string{numbers[other]}, "allowed_destinations": []string{numbers[other]}, "max_calls": 2, "max_turns": 8, "max_duration_seconds": 20, "max_context_bytes": 32768, "max_cost_usd": 0.025}
		if initiate {
			cfg["initiate_to"] = numbers[other]
			cfg["opening_prompt"] = "Make one short encrypted test call."
		} else {
			cfg["initiate_to"] = numbers[other]
			cfg["initiate_after_incoming"] = true
			cfg["opening_prompt"] = "Return one short encrypted test call."
		}
		config := filepath.Join(dir, actor+"-runtime.json")
		write(config, cfg)
		processCtx, stop := context.WithCancel(ctx)
		cmd := exec.CommandContext(processCtx, runtime, "comlink", "--config", config)
		cmd.Dir = dir
		cmd.Env = []string{"PATH=/usr/bin:/bin"}
		cmd.Cancel = func() error { return cmd.Process.Signal(os.Interrupt) }
		cmd.WaitDelay = 3 * time.Second
		output := new(bytes.Buffer)
		cmd.Stdout, cmd.Stderr = output, output
		if err := cmd.Start(); err != nil {
			stop()
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		processes = append(processes, process{stop, done, output})
	}
	start("b", false)
	deadline := time.Now().Add(10 * time.Second)
	for {
		raw, err := g.Bridge.Call(ctx, map[string]any{"op": "whois", "number": numbers["b"]})
		var presence struct {
			Online bool `json:"online"`
		}
		if err == nil && json.Unmarshal(raw, &presence) == nil && presence.Online {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("receiver did not register")
		}
		time.Sleep(10 * time.Millisecond)
	}
	start("a", true)
	for i := 0; i < 2; i++ {
		select {
		case <-hungup:
		case <-ctx.Done():
			modelMu.Lock()
			aSteps, bSteps, forward, reverse := steps["a"], steps["b"], verified, reverseVerified
			modelMu.Unlock()
			t.Fatalf("runtime call/callback incomplete: completed=%d model-turns-a=%d model-turns-b=%d forward=%t reverse=%t", i, aSteps, bSteps, forward, reverse)
		}
	}
	modelMu.Lock()
	passed := verified && reverseVerified && steps["a"] == 6 && steps["b"] == 6
	modelMu.Unlock()
	if !passed {
		t.Fatal("runtime circuit incomplete")
	}
	stop()
	_ = filepath.WalkDir(dir, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if bytes.Contains(raw, []byte(challenge)) || bytes.Contains(raw, []byte(wantReply)) || bytes.Contains(raw, []byte(reverseChallenge)) || bytes.Contains(raw, []byte(wantReverseReply)) {
			t.Error("speech was persisted by runtime")
		}
		return nil
	})
}
