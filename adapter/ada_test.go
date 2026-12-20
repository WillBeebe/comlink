package adapter

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestAdaBaseURLAndEnvResolution(t *testing.T) {
	t.Setenv(EnvAdaBaseURL, "")
	if got := ResolveAdaBaseURL(""); got != DefaultAdaBaseURL {
		t.Fatalf("default Ada base URL = %q, want %q", got, DefaultAdaBaseURL)
	}
	t.Setenv(EnvAdaBaseURL, "https://ada-staging.example.com")
	if got := ResolveAdaBaseURL(""); got != "https://ada-staging.example.com/v1" {
		t.Fatalf("env Ada base URL = %q", got)
	}
	if got := ResolveAdaBaseURL("http://127.0.0.1:9999/v1/"); got != "http://127.0.0.1:9999/v1" {
		t.Fatalf("explicit Ada base URL = %q", got)
	}

	t.Setenv(EnvAdaAPIKey, "ada-env-secret")
	key, err := ResolveAdaAPIKey("", "")
	if err != nil || key != "ada-env-secret" {
		t.Fatalf("ResolveAdaAPIKey env = (%q, %v)", key, err)
	}
}

func TestAdaClientEndpointsAndAuth(t *testing.T) {
	const expectedKey = "ada-test-bearer-key"
	var sawModels, sawChat, sawResponses, sawFariStream atomic.Int32
	var rejectTool atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+expectedKey {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/models":
			sawModels.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"object": "list",
				"data": []map[string]any{
					{"id": "glm-5.3-flash", "object": "model", "owned_by": "ada"},
					{"id": "deepseek-chat", "object": "model", "owned_by": "ada"},
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/chat/completions":
			sawChat.Add(1)
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["stream"] != false || body["tool_choice"] != "none" {
				http.Error(w, "bad body", http.StatusBadRequest)
				return
			}
			msg := map[string]any{"role": "assistant", "content": `[{"name":"say","text":"hello from ada"}]`}
			if rejectTool.Load() {
				msg["tool_calls"] = []any{map[string]any{"id": "bad", "type": "function"}}
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "chatcmpl_ada", "object": "chat.completion", "model": body["model"],
				"choices": []any{map[string]any{"index": 0, "message": msg, "finish_reason": "stop"}},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/responses":
			sawResponses.Add(1)
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["store"] != false || body["stream"] != false {
				http.Error(w, "bad responses body", http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "resp_ada", "object": "response", "status": "completed", "model": body["model"],
				"output": []any{
					map[string]any{
						"id": "msg_1", "type": "message", "role": "assistant", "status": "completed",
						"content": []any{map[string]any{"type": "output_text", "text": `[{"name":"hangup"}]`}},
					},
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/fari/stream":
			sawFariStream.Add(1)
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["fari_format"] != "tokens" {
				http.Error(w, "bad fari format", http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "event: receipt\ndata: {\"frame\":\"f1\",\"tokens\":[42,0,65535]}\n\n")
			_, _ = io.WriteString(w, "event: reply\ndata: {\"text\":\"Approved\"}\n\n")
		case r.URL.Path == "/v1/redirect":
			http.Redirect(w, r, "/v1/models", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	t.Setenv(EnvAdaBaseURL, srv.URL)
	t.Setenv(EnvAdaAPIKey, expectedKey)

	client, err := NewAdaClient(AdaConfig{Model: "glm-5.3-flash"})
	if err != nil {
		t.Fatalf("NewAdaClient: %v", err)
	}
	ctx := context.Background()

	models, err := client.ListModels(ctx)
	if err != nil || len(models.Data) != 2 || models.Data[0].ID != "glm-5.3-flash" {
		t.Fatalf("ListModels = (%+v, %v)", models, err)
	}
	chat, err := client.ChatCompletions(ctx, AdaChatRequest{
		Messages: []AdaChatMessage{{Role: "user", Content: "ping"}},
	})
	if err != nil || len(chat.Choices) != 1 || !strings.Contains(chat.Choices[0].Message.Content, "hello from ada") {
		t.Fatalf("ChatCompletions = (%+v, %v)", chat, err)
	}
	resp, err := client.Responses(ctx, AdaResponsesRequest{Input: "ping"})
	if err != nil || len(resp.Output) != 1 || resp.Output[0].Content[0].Text != `[{"name":"hangup"}]` {
		t.Fatalf("Responses = (%+v, %v)", resp, err)
	}
	events, err := client.FariStream(ctx, AdaFariStreamRequest{
		Messages:   []AdaChatMessage{{Role: "user", Content: "tokens"}},
		FariFormat: "tokens",
	}, nil)
	if err != nil || len(events) != 2 || events[0].Event != "receipt" || events[1].Event != "reply" {
		t.Fatalf("FariStream = (%+v, %v)", events, err)
	}

	// Tool call responses must be refused by Fari ClassifyResponseSafety.
	rejectTool.Store(true)
	if _, err := client.ChatCompletions(ctx, AdaChatRequest{
		Messages: []AdaChatMessage{{Role: "user", Content: "ping"}},
	}); err == nil {
		t.Fatal("expected tool_calls response to be refused")
	}

	if sawModels.Load() != 1 || sawChat.Load() != 2 || sawResponses.Load() != 1 || sawFariStream.Load() != 1 {
		t.Fatalf("unexpected upstream counts: models=%d chat=%d responses=%d fari=%d",
			sawModels.Load(), sawChat.Load(), sawResponses.Load(), sawFariStream.Load())
	}
}

func TestInferenceGateAdaFirstClassSupport(t *testing.T) {
	const upstreamKey = "ada-upstream-secret"
	var upstreamInferenceCalls atomic.Int32
	var upstreamModelsCalls atomic.Int32

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+upstreamKey {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/models":
			upstreamModelsCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"object":"list","data":[{"id":"ada-model"}]}`)
		case r.Method == http.MethodPost && r.URL.Path == "/v1/chat/completions":
			upstreamInferenceCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"id":"c1","object":"chat.completion","model":"ada-model","choices":[{"index":0,"message":{"role":"assistant","content":"[{\"name\":\"say\",\"text\":\"ada-chat\"}]"},"finish_reason":"stop"}]}`)
		case r.Method == http.MethodPost && r.URL.Path == "/v1/responses":
			upstreamInferenceCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"id":"r1","object":"response","status":"completed","model":"ada-model","output":[{"id":"m1","type":"message","role":"assistant","status":"completed","content":[{"type":"output_text","text":"ada-resp"}]}]}`)
		case r.Method == http.MethodPost && r.URL.Path == "/v1/fari/stream":
			upstreamInferenceCalls.Add(1)
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "event: receipt\ndata: {\"frame\":\"abc\"}\n\nevent: done\ndata: {\"ok\":true}\n\n")
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	// 1. GET /v1/models succeeds with Bearer token, does NOT consume single-use inference budget,
	//    then POST /v1/fari/stream succeeds once, and a second POST is denied by budget!
	gate, err := StartInferenceGate(GateConfig{
		BaseURL: upstream.URL + "/v1",
		Model:   "ada-model",
		APIKey:  upstreamKey,
	}, "ada")
	if err != nil {
		t.Fatalf("StartInferenceGate(ada): %v", err)
	}
	defer gate.Close()

	doReq := func(method, path, token string, body any) (int, string) {
		var rdr io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		}
		req, _ := http.NewRequest(method, gate.URL+path, rdr)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
		if err != nil {
			t.Fatalf("gate request %s %s: %v", method, path, err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(raw)
	}

	// Wrong token and wrong route refused before touching upstream.
	if code, _ := doReq(http.MethodGet, "/models", "wrong", nil); code != http.StatusBadGateway {
		t.Fatalf("wrong token GET /models status = %d, want 502", code)
	}
	if code, _ := doReq(http.MethodPost, "/unknown", gate.Token, map[string]any{"model": "ada-model"}); code != http.StatusBadGateway {
		t.Fatalf("unknown route status = %d, want 502", code)
	}
	if upstreamModelsCalls.Load() != 0 || upstreamInferenceCalls.Load() != 0 {
		t.Fatal("denied requests must not hit upstream")
	}

	// Valid GET /v1/models allowed read-only.
	code, body := doReq(http.MethodGet, "/models", gate.Token, nil)
	if code != http.StatusOK || !strings.Contains(body, "ada-model") {
		t.Fatalf("GET /models = (%d, %q)", code, body)
	}

	// Model mismatch refused without burning budget.
	if code, _ := doReq(http.MethodPost, "/fari/stream", gate.Token, map[string]any{"model": "wrong-model"}); code != http.StatusBadGateway {
		t.Fatalf("model mismatch status = %d, want 502", code)
	}

	// Valid POST /v1/fari/stream succeeds once.
	code, body = doReq(http.MethodPost, "/fari/stream", gate.Token, map[string]any{
		"model": "ada-model", "fari_format": "tokens", "messages": []any{map[string]any{"role": "user", "content": "hi"}},
	})
	if code != http.StatusOK || !strings.Contains(body, "event: receipt") || !strings.Contains(body, "event: done") {
		t.Fatalf("POST /fari/stream = (%d, %q)", code, body)
	}

	// Second inference POST denied by single-use budget.
	if code, _ := doReq(http.MethodPost, "/chat/completions", gate.Token, map[string]any{"model": "ada-model"}); code != http.StatusBadGateway {
		t.Fatalf("second inference status = %d, want 502", code)
	}

	// 2. Verify POST /v1/responses and POST /v1/chat/completions on fresh Ada gates.
	gateResp, err := StartInferenceGate(GateConfig{BaseURL: upstream.URL + "/v1", Model: "ada-model", APIKey: upstreamKey}, "ada")
	if err != nil {
		t.Fatalf("StartInferenceGate(ada responses): %v", err)
	}
	defer gateResp.Close()
	req, _ := http.NewRequest(http.MethodPost, gateResp.URL+"/responses", strings.NewReader(`{"model":"ada-model","input":"hi"}`))
	req.Header.Set("Authorization", "Bearer "+gateResp.Token)
	req.Header.Set("Content-Type", "application/json")
	r, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		t.Fatalf("ada responses via gate: %v", err)
	}
	raw, _ := io.ReadAll(r.Body)
	r.Body.Close()
	if r.StatusCode != http.StatusOK || !strings.Contains(string(raw), "response.completed") {
		t.Fatalf("ada responses SSE = (%d, %q)", r.StatusCode, string(raw))
	}

	// 3. Verify native Ada CodingBridge turn through InferenceGate!
	t.Setenv(EnvAdaBaseURL, upstream.URL+"/v1")
	t.Setenv(EnvAdaAPIKey, upstreamKey)
	bridge, err := NewCodingBridge(CodingConfig{
		Runtime:      "ada",
		Model:        "ada-model",
		AllowedPeers: []string{strings.Repeat("a", 128)},
		MaxRequests:  2,
	}, nil)
	if err != nil {
		t.Fatalf("NewCodingBridge(ada): %v", err)
	}
	ev := Event{Type: "say", Call: strings.Repeat("b", 64), Sender: strings.Repeat("a", 128), Text: "hello"}
	actions, err := bridge.Handle(context.Background(), ev, []Event{ev})
	if err != nil || len(actions) != 1 || actions[0].Name != "say" || actions[0].Text != "ada-chat" {
		t.Fatalf("native Ada CodingBridge.Handle = (%+v, %v)", actions, err)
	}
	if bridge.Remaining() != 1 {
		t.Fatalf("bridge remaining = %d, want 1", bridge.Remaining())
	}
}
