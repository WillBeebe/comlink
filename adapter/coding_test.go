package adapter

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestNewHandsetToolsDoNotExpandCallbackPermissions(t *testing.T) {
	makeList := func(names ...string) map[string]any {
		arr := make([]any, 0, len(names))
		for _, n := range names {
			arr = append(arr, map[string]any{"name": n})
		}
		return map[string]any{"tools": arr}
	}
	var base []string
	for n := range HandsetTools {
		base = append(base, n)
	}
	if err := ValidateToolList(makeList(base...)); err != nil {
		t.Fatalf("base tools invalid: %v", err)
	}
	withContacts := append([]string(nil), base...)
	for n := range ContactTools {
		withContacts = append(withContacts, n)
	}
	if err := ValidateToolList(makeList(withContacts...)); err != nil {
		t.Fatalf("base+contact tools invalid: %v", err)
	}
	if HandsetTools["contacts_save"] {
		t.Fatal("contacts_save must not be in HandsetTools")
	}
	withExtra := append(append([]string(nil), base...), "update_profile", "shell")
	if err := ValidateToolList(makeList(withExtra...)); err != nil {
		t.Fatalf("extra tools should not break validation: %v", err)
	}
	if HandsetTools["shell"] {
		t.Fatal("shell must not be in HandsetTools")
	}
	var missingSay []string
	for _, n := range base {
		if n != "say" {
			missingSay = append(missingSay, n)
		}
	}
	if err := ValidateToolList(makeList(missingSay...)); err == nil {
		t.Fatal("missing say must fail validation")
	}
}

func TestUnverifiedRuntimesAndVersionsRefusedBeforeLaunch(t *testing.T) {
	for _, rt := range []string{"cursor", "grok-build"} {
		_, err := ValidateCodingConfig(CodingConfig{
			Runtime: rt, RuntimeBinary: "/unused", BaseURL: "https://example.com/v1",
			Model: "m", APIKeyFile: "/unused", AllowedPeers: []string{}, MaxRequests: 1,
		}, nil)
		if err == nil {
			t.Fatalf("unverified runtime %q must be refused", rt)
		}
	}

	_, err := ValidateCodingConfig(CodingConfig{
		Runtime: "codex", RuntimeBinary: "/unused", BaseURL: "https://example.com/v1",
		Model: "m", APIKeyFile: "/unused", AllowedPeers: []string{}, MaxRequests: 1,
	}, func(string, []string, []string) (string, error) {
		return "codex-cli unknown", nil
	})
	if err == nil {
		t.Fatal("unverified codex version must be refused")
	}
}

func TestGateAuthRouteAndBudgetResponses(t *testing.T) {
	var requests atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		var b map[string]any
		_ = json.NewDecoder(r.Body).Decode(&b)
		if r.URL.Path != "/v1/responses" || b["model"] != "fixture-model" || b["stream"] != false || b["store"] != false {
			http.Error(w, "bad upstream payload", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": "resp_fixture", "object": "response", "created_at": 1, "status": "completed", "model": "fixture-model",
			"output": []any{
				map[string]any{
					"id": "msg_fixture", "type": "message", "role": "assistant", "status": "completed",
					"content": []any{map[string]any{"type": "output_text", "text": `[{"name":"say","text":"ok"}]`}},
				},
			},
			"usage": map[string]any{"input_tokens": 10, "output_tokens": 10, "total_tokens": 20},
		})
	}))
	defer upstream.Close()

	gate, err := StartInferenceGate(GateConfig{
		BaseURL: upstream.URL + "/v1", Model: "fixture-model", APIKey: "synthetic", MaxTokens: 512,
	}, "responses")
	if err != nil {
		t.Fatalf("StartInferenceGate: %v", err)
	}
	defer gate.Close()

	body, _ := json.Marshal(map[string]any{
		"model":  "fixture-model",
		"input":  []any{map[string]any{"role": "user", "content": `{"events":[{"type":"say","text":"fixture"}]}`}},
		"tools":  []any{map[string]any{"type": "function", "name": "shell"}},
		"stream": true, "store": true, "max_output_tokens": 999999,
	})
	post := func(path, token string) (int, string) {
		req, _ := http.NewRequest(http.MethodPost, gate.URL+path, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
		if err != nil {
			t.Fatalf("post %s: %v", path, err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(raw)
	}

	if code, _ := post("/responses", "wrong"); code != http.StatusBadGateway {
		t.Fatalf("wrong token status = %d, want 502", code)
	}
	if code, _ := post("/other", gate.Token); code != http.StatusBadGateway {
		t.Fatalf("wrong route status = %d, want 502", code)
	}
	if requests.Load() != 0 {
		t.Fatalf("upstream requests = %d, want 0", requests.Load())
	}
	code, respBody := post("/responses", gate.Token)
	if code != http.StatusOK || !strings.Contains(respBody, "response.completed") {
		t.Fatalf("valid responses call = (%d, %q)", code, respBody)
	}
	if code, _ := post("/responses", gate.Token); code != http.StatusBadGateway {
		t.Fatalf("second request must be refused by budget, got %d", code)
	}
	if requests.Load() != 1 {
		t.Fatalf("upstream requests = %d, want 1", requests.Load())
	}
}

func TestNoPromptInOpenCodeCommandAndMemoryDB(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "instructions.md"), []byte("owner role"), 0o600); err != nil {
		t.Fatalf("write instructions: %v", err)
	}
	args, env, err := BuildCodingCommand(CodingConfig{
		Runtime: "opencode", RuntimeBinary: "/opencode", Model: "fixture-model",
	}, dir, "http://127.0.0.1:1/v1", "synthetic")
	if err != nil {
		t.Fatalf("BuildCodingCommand: %v", err)
	}
	if env["OPENCODE_DB"] != ":memory:" {
		t.Fatalf("OPENCODE_DB = %q, want :memory:", env["OPENCODE_DB"])
	}
	if strings.Contains(strings.Join(args, " "), "owner role") {
		t.Fatal("owner role prompt must not appear in argv")
	}
	info, err := os.Lstat(filepath.Join(dir, "data", "opencode", "log", "opencode.log"))
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatal("opencode.log must be a symlink to /dev/null")
	}
}

func TestGateAnthropicBetaAndChatProtocols(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/messages":
			if r.Header.Get("x-api-key") != "anth-key" || r.Header.Get("anthropic-version") != "2023-06-01" {
				http.Error(w, "bad anthropic headers", http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"id":"msg_1","type":"message","role":"assistant","model":"claude-test","content":[{"type":"text","text":"hello anthropic"}],"usage":{"output_tokens":5}}`)
		case "/v1/chat/completions":
			if r.Header.Get("Authorization") != "Bearer chat-key" {
				http.Error(w, "bad bearer", http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"id":"c1","object":"chat.completion","model":"chat-test","choices":[{"index":0,"message":{"role":"assistant","content":"hello chat"},"finish_reason":"stop"}]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	// Anthropic with x-api-key and ?beta=true
	anthGate, err := StartInferenceGate(GateConfig{BaseURL: upstream.URL + "/v1", Model: "claude-test", APIKey: "anth-key"}, "anthropic")
	if err != nil {
		t.Fatalf("StartInferenceGate(anthropic): %v", err)
	}
	defer anthGate.Close()

	req, _ := http.NewRequest(http.MethodPost, anthGate.URL+"/messages?beta=true", strings.NewReader(`{"model":"claude-test","messages":[]}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-api-key", anthGate.Token)
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		t.Fatalf("anthropic gate req: %v", err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), "message_stop") || !strings.Contains(string(raw), "hello anthropic") {
		t.Fatalf("anthropic SSE = (%d, %q)", resp.StatusCode, string(raw))
	}

	// Chat with Bearer
	chatGate, err := StartInferenceGate(GateConfig{BaseURL: upstream.URL + "/v1", Model: "chat-test", APIKey: "chat-key"}, "chat")
	if err != nil {
		t.Fatalf("StartInferenceGate(chat): %v", err)
	}
	defer chatGate.Close()

	req2, _ := http.NewRequest(http.MethodPost, chatGate.URL+"/chat/completions", strings.NewReader(`{"model":"chat-test","messages":[]}`))
	req2.Header.Set("Content-Type", "application/json")
	req2.Header.Set("Authorization", "Bearer "+chatGate.Token)
	resp2, err := (&http.Client{Timeout: 5 * time.Second}).Do(req2)
	if err != nil {
		t.Fatalf("chat gate req: %v", err)
	}
	raw2, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK || !strings.Contains(string(raw2), "data: [DONE]") || !strings.Contains(string(raw2), "hello chat") {
		t.Fatalf("chat SSE = (%d, %q)", resp2.StatusCode, string(raw2))
	}
}
