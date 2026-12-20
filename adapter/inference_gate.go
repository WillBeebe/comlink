package adapter

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/WillBeebe/comlink/adapter/gatepolicy"
)

const (
	maxGateRequestBytes  = 1048576
	maxGateResponseBytes = 262144
)

// GateConfig configures an isolated one-request loopback InferenceGate.
type GateConfig struct {
	BaseURL   string
	Model     string
	APIKey    string
	MaxTokens int
	Timeout   time.Duration
}

// InferenceGate is a killable loopback HTTP gate enforcing one tool-free
// inference request per turn using the Fari-compiled gatepolicy module.
type InferenceGate struct {
	URL      string
	Token    string
	Protocol string

	config     GateConfig
	protoEnum  gatepolicy.Protocol
	listener   net.Listener
	server     *http.Server
	httpClient *http.Client

	mu       sync.Mutex
	used     bool
	closed   bool
	failed   atomic.Bool
	failedCh chan struct{}
	cancel   context.CancelFunc
	baseCtx  context.Context
}

// ParseGateProtocol maps a protocol name ("chat", "responses", "anthropic", "ada")
// into its closed Fari gatepolicy.Protocol tag.
func ParseGateProtocol(protocol string) (gatepolicy.Protocol, error) {
	switch strings.ToLower(strings.TrimSpace(protocol)) {
	case "", "chat":
		return gatepolicy.ProtocolChat, nil
	case "responses":
		return gatepolicy.ProtocolResponses, nil
	case "anthropic":
		return gatepolicy.ProtocolAnthropic, nil
	case "ada":
		return gatepolicy.ProtocolAda, nil
	default:
		return 0, fmt.Errorf("unsupported gate protocol %q", protocol)
	}
}

// StartInferenceGate starts a loopback InferenceGate listening on 127.0.0.1:0.
// Call Close() when the turn completes or is cancelled.
func StartInferenceGate(cfg GateConfig, protocol string) (*InferenceGate, error) {
	protoEnum, err := ParseGateProtocol(protocol)
	if err != nil {
		return nil, err
	}
	if protoEnum == gatepolicy.ProtocolAda {
		cfg.BaseURL = ResolveAdaBaseURL(cfg.BaseURL)
		if strings.TrimSpace(cfg.APIKey) == "" {
			if key, kerr := ResolveAdaAPIKey("", ""); kerr == nil {
				cfg.APIKey = key
			}
		}
	}
	if err := ValidateProviderURL(cfg.BaseURL); err != nil {
		return nil, err
	}
	if cfg.MaxTokens <= 0 {
		cfg.MaxTokens = 512
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 30 * time.Second
	}

	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	g := &InferenceGate{
		URL:        "http://" + ln.Addr().String() + "/v1",
		Token:      hex.EncodeToString(tokenBytes),
		Protocol:   strings.ToLower(strings.TrimSpace(protocol)),
		config:     cfg,
		protoEnum:  protoEnum,
		listener:   ln,
		httpClient: newNoRedirectClient(cfg.Timeout),
		failedCh:   make(chan struct{}),
		cancel:     cancel,
		baseCtx:    ctx,
	}
	if g.Protocol == "" {
		g.Protocol = "chat"
	}
	g.server = &http.Server{
		Handler:           http.HandlerFunc(g.handleHTTP),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		_ = g.server.Serve(ln)
	}()
	return g, nil
}

// Failed reports whether a budgeted upstream request failed or was refused.
func (g *InferenceGate) Failed() bool {
	return g.failed.Load()
}

// FailedChan returns a channel closed as soon as a budgeted request fails.
func (g *InferenceGate) FailedChan() <-chan struct{} {
	return g.failedCh
}

// Close immediately terminates the loopback listener and cancels any in-flight
// upstream inference call so no goroutine retains ended-call speech.
func (g *InferenceGate) Close() error {
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		return nil
	}
	g.closed = true
	g.mu.Unlock()

	g.cancel()
	g.httpClient.CloseIdleConnections()
	return g.server.Close()
}

func (g *InferenceGate) markFailed() {
	if g.failed.CompareAndSwap(false, true) {
		close(g.failedCh)
	}
}

func classifyHTTPMethod(method string) gatepolicy.HttpMethod {
	switch method {
	case http.MethodGet:
		return gatepolicy.HttpMethodGet
	case http.MethodPost:
		return gatepolicy.HttpMethodPost
	default:
		return gatepolicy.HttpMethodOtherMethod
	}
}

func classifyRoute(requestURI string) gatepolicy.RouteKind {
	switch requestURI {
	case "/v1/chat/completions":
		return gatepolicy.RouteKindChatCompletions
	case "/v1/responses":
		return gatepolicy.RouteKindResponsesRoute
	case "/v1/messages":
		return gatepolicy.RouteKindMessagesRoute
	case "/v1/messages?beta=true":
		return gatepolicy.RouteKindMessagesBetaRoute
	case "/v1/models":
		return gatepolicy.RouteKindModelsRoute
	case "/v1/fari/stream":
		return gatepolicy.RouteKindFariStreamRoute
	default:
		return gatepolicy.RouteKindUnknownRoute
	}
}

func canonicalRoutePath(route gatepolicy.RouteKind) string {
	switch route {
	case gatepolicy.RouteKindChatCompletions:
		return "/v1/chat/completions"
	case gatepolicy.RouteKindResponsesRoute:
		return "/v1/responses"
	case gatepolicy.RouteKindMessagesRoute, gatepolicy.RouteKindMessagesBetaRoute:
		return "/v1/messages"
	case gatepolicy.RouteKindModelsRoute:
		return "/v1/models"
	case gatepolicy.RouteKindFariStreamRoute:
		return "/v1/fari/stream"
	default:
		return ""
	}
}

func (g *InferenceGate) classifyAuth(r *http.Request) gatepolicy.AuthKind {
	wantBearer := "Bearer " + g.Token
	gotAuth := r.Header.Get("Authorization")
	if len(gotAuth) == len(wantBearer) && subtle.ConstantTimeCompare([]byte(gotAuth), []byte(wantBearer)) == 1 {
		return gatepolicy.AuthKindBearerAuth
	}
	gotKey := r.Header.Get("x-api-key")
	if len(gotKey) == len(g.Token) && subtle.ConstantTimeCompare([]byte(gotKey), []byte(g.Token)) == 1 {
		return gatepolicy.AuthKindAnthropicKeyAuth
	}
	return gatepolicy.AuthKindMissingOrInvalidAuth
}

func classifySize(length int64) gatepolicy.SizeClass {
	if length <= 0 {
		return gatepolicy.SizeClassSizeZeroOrNegative
	}
	if length > maxGateRequestBytes {
		return gatepolicy.SizeClassSizeTooLarge
	}
	return gatepolicy.SizeClassSizeValid
}

func (g *InferenceGate) handleHTTP(w http.ResponseWriter, r *http.Request) {
	defer func() {
		if rec := recover(); rec != nil {
			g.mu.Lock()
			used := g.used
			g.mu.Unlock()
			if used {
				g.markFailed()
			}
			http.Error(w, "Comlink inference refused or failed", http.StatusBadGateway)
		}
	}()

	if err := g.processRequest(w, r); err != nil {
		g.mu.Lock()
		used := g.used
		g.mu.Unlock()
		if used {
			g.markFailed()
		}
		http.Error(w, "Comlink inference refused or failed", http.StatusBadGateway)
	}
}

func (g *InferenceGate) processRequest(w http.ResponseWriter, r *http.Request) error {
	method := classifyHTTPMethod(r.Method)
	route := classifyRoute(r.URL.RequestURI())
	auth := g.classifyAuth(r)

	// Fast-path check for read-only Ada GET /v1/models (does not require body/model/budget).
	if method == gatepolicy.HttpMethodGet {
		verdict, err := gatepolicy.EvaluateGate(g.protoEnum, method, route, auth, gatepolicy.SizeClassSizeValid, true, false)
		if err != nil || verdict != gatepolicy.GateVerdictAllowReadOnly {
			return errors.New("route/auth denied")
		}
		return g.proxyModels(w, r.Context())
	}

	// Pre-check method, route, and auth before reading body.
	preVerdict, err := gatepolicy.EvaluateGate(g.protoEnum, method, route, auth, gatepolicy.SizeClassSizeValid, true, false)
	if err != nil || preVerdict != gatepolicy.GateVerdictAllowInference {
		return errors.New("route/auth denied")
	}

	// Check declared Content-Length and bounded body read.
	sizeClass := classifySize(r.ContentLength)
	var bodyBytes []byte
	if sizeClass == gatepolicy.SizeClassSizeValid {
		raw, ok, rerr := readBounded(r.Body, maxGateRequestBytes)
		if rerr != nil {
			return errors.New("body read failed")
		}
		if !ok {
			sizeClass = gatepolicy.SizeClassSizeTooLarge
		} else {
			bodyBytes = raw
			sizeClass = classifySize(int64(len(bodyBytes)))
		}
	}

	var body map[string]any
	modelMatches := false
	if sizeClass == gatepolicy.SizeClassSizeValid {
		if err := json.Unmarshal(bodyBytes, &body); err != nil || body == nil {
			return errors.New("invalid json")
		}
		if m, ok := body["model"].(string); ok && m == g.config.Model {
			modelMatches = true
		}
	}

	// Atomically evaluate full Fari policy with budget state under mutex.
	g.mu.Lock()
	verdict, verr := gatepolicy.EvaluateGate(g.protoEnum, method, route, auth, sizeClass, modelMatches, g.used)
	if verr != nil || verdict != gatepolicy.GateVerdictAllowInference {
		g.mu.Unlock()
		return errors.New("gate policy denied request")
	}
	g.used = true
	g.mu.Unlock()

	return g.proxyInference(w, r.Context(), route, body)
}

func (g *InferenceGate) setUpstreamAuth(req *http.Request) error {
	mode, err := gatepolicy.SelectUpstreamAuth(g.protoEnum)
	if err != nil {
		return err
	}
	switch mode {
	case gatepolicy.UpstreamAuthModeUpstreamAnthropicKey:
		req.Header.Set("x-api-key", g.config.APIKey)
		req.Header.Set("anthropic-version", "2023-06-01")
	case gatepolicy.UpstreamAuthModeUpstreamBearer:
		req.Header.Set("Authorization", "Bearer "+g.config.APIKey)
	default:
		return errors.New("unknown upstream auth mode")
	}
	return nil
}

func (g *InferenceGate) upstreamURL(route gatepolicy.RouteKind) string {
	base := strings.TrimRight(g.config.BaseURL, "/")
	suffix := strings.TrimPrefix(canonicalRoutePath(route), "/v1")
	return base + suffix
}

func (g *InferenceGate) proxyModels(w http.ResponseWriter, reqCtx context.Context) error {
	ctx, cancel := context.WithCancel(g.baseCtx)
	defer cancel()
	go func() {
		select {
		case <-reqCtx.Done():
			cancel()
		case <-ctx.Done():
		}
	}()

	upReq, err := http.NewRequestWithContext(ctx, http.MethodGet, g.upstreamURL(gatepolicy.RouteKindModelsRoute), nil)
	if err != nil {
		return err
	}
	if err := g.setUpstreamAuth(upReq); err != nil {
		return err
	}
	resp, err := g.httpClient.Do(upReq)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return errors.New("upstream models failed")
	}
	raw, withinLimit, err := readBounded(resp.Body, maxGateResponseBytes)
	if err != nil || !withinLimit {
		return errors.New("models response size")
	}
	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return errors.New("invalid models json")
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, err = w.Write(raw)
	return err
}

func (g *InferenceGate) proxyInference(w http.ResponseWriter, reqCtx context.Context, route gatepolicy.RouteKind, body map[string]any) error {
	respFmt, err := gatepolicy.SelectResponseFormat(g.protoEnum, route)
	if err != nil {
		return err
	}

	// Sanitize request body according to route/format.
	body["tools"] = []any{}
	delete(body, "stream_options")
	switch respFmt {
	case gatepolicy.ResponseFormatSseResponses:
		body["stream"] = false
		body["tool_choice"] = "none"
		body["store"] = false
		body["max_output_tokens"] = g.config.MaxTokens
		delete(body, "previous_response_id")
	case gatepolicy.ResponseFormatSseAnthropic:
		body["stream"] = false
		delete(body, "tool_choice")
		delete(body, "thinking")
		delete(body, "max_completion_tokens")
		body["max_tokens"] = g.config.MaxTokens
	case gatepolicy.ResponseFormatSseFariStream:
		delete(body, "tool_choice")
		delete(body, "max_completion_tokens")
		body["max_tokens"] = g.config.MaxTokens
		if ff, ok := body["fari_format"]; ok {
			s, okStr := ff.(string)
			if !okStr || (s != "" && s != "text" && s != "tokens") {
				return errors.New("invalid fari_format")
			}
		}
	default: // SseChat
		body["stream"] = false
		body["tool_choice"] = "none"
		delete(body, "max_completion_tokens")
		body["max_tokens"] = g.config.MaxTokens
	}

	encoded, err := json.Marshal(body)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithCancel(g.baseCtx)
	defer cancel()
	go func() {
		select {
		case <-reqCtx.Done():
			cancel()
		case <-ctx.Done():
		}
	}()

	upReq, err := http.NewRequestWithContext(ctx, http.MethodPost, g.upstreamURL(route), bytes.NewReader(encoded))
	if err != nil {
		return err
	}
	upReq.Header.Set("Content-Type", "application/json")
	if respFmt == gatepolicy.ResponseFormatSseFariStream {
		upReq.Header.Set("Accept", "text/event-stream")
	}
	if err := g.setUpstreamAuth(upReq); err != nil {
		return err
	}

	resp, err := g.httpClient.Do(upReq)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return errors.New("upstream error")
	}

	if respFmt == gatepolicy.ResponseFormatSseFariStream {
		return g.forwardFariStream(w, resp.Body)
	}

	raw, withinLimit, err := readBounded(resp.Body, maxGateResponseBytes)
	if err != nil {
		return err
	}
	if !withinLimit {
		safety, _ := gatepolicy.ClassifyResponseSafety(false, false, false)
		return fmt.Errorf("response refused: %d", safety)
	}
	var value map[string]any
	if err := json.Unmarshal(raw, &value); err != nil {
		return errors.New("invalid upstream json")
	}

	switch respFmt {
	case gatepolicy.ResponseFormatSseResponses:
		return g.writeResponsesSSE(w, value)
	case gatepolicy.ResponseFormatSseAnthropic:
		return g.writeAnthropicSSE(w, value)
	default:
		return g.writeChatSSE(w, value)
	}
}

func (g *InferenceGate) forwardFariStream(w http.ResponseWriter, body io.Reader) error {
	events, err := parseFariSSE(body, maxGateResponseBytes, nil)
	if err != nil {
		return err
	}
	safety, perr := gatepolicy.ClassifyResponseSafety(true, len(events) > 0, false)
	if perr != nil || safety != gatepolicy.PayloadSafetySafeTextOnly {
		return errors.New("fari stream refused")
	}
	var buf bytes.Buffer
	for _, ev := range events {
		buf.WriteString("event: ")
		buf.WriteString(ev.Event)
		buf.WriteString("\ndata: ")
		buf.WriteString(ev.Data)
		buf.WriteString("\n\n")
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)
	_, err = w.Write(buf.Bytes())
	return err
}

func (g *InferenceGate) writeResponsesSSE(w http.ResponseWriter, value map[string]any) error {
	outputRaw, _ := value["output"].([]any)
	hasText := len(outputRaw) > 0
	hasTool := false
	for _, rawItem := range outputRaw {
		item, ok := rawItem.(map[string]any)
		if !ok {
			hasTool = true
			break
		}
		typ, _ := item["type"].(string)
		if typ != "message" && typ != "reasoning" {
			hasTool = true
			break
		}
		if typ == "message" {
			parts, _ := item["content"].([]any)
			for _, rawPart := range parts {
				part, ok := rawPart.(map[string]any)
				if !ok || part["type"] != "output_text" {
					hasTool = true
					break
				}
			}
		}
	}
	safety, err := gatepolicy.ClassifyResponseSafety(true, hasText, hasTool)
	if err != nil || safety != gatepolicy.PayloadSafetySafeTextOnly {
		return errors.New("non-text response")
	}

	createdResp := cloneMap(value)
	createdResp["output"] = []any{}
	createdResp["status"] = "in_progress"
	events := []map[string]any{
		{"type": "response.created", "response": createdResp},
	}
	for idx, rawItem := range outputRaw {
		item := rawItem.(map[string]any)
		addedItem := item
		if item["type"] == "message" {
			addedItem = cloneMap(item)
			addedItem["content"] = []any{}
		}
		events = append(events, map[string]any{
			"type":         "response.output_item.added",
			"output_index": idx,
			"item":         addedItem,
		})
		if item["type"] == "message" {
			parts, _ := item["content"].([]any)
			for partIdx, rawPart := range parts {
				part := rawPart.(map[string]any)
				partEmpty := cloneMap(part)
				partEmpty["text"] = ""
				text, _ := part["text"].(string)
				events = append(events,
					map[string]any{
						"type": "response.content_part.added", "item_id": item["id"],
						"output_index": idx, "content_index": partIdx, "part": partEmpty,
					},
					map[string]any{
						"type": "response.output_text.delta", "item_id": item["id"],
						"output_index": idx, "content_index": partIdx, "delta": text,
					},
					map[string]any{
						"type": "response.output_text.done", "item_id": item["id"],
						"output_index": idx, "content_index": partIdx, "text": text,
					},
					map[string]any{
						"type": "response.content_part.done", "item_id": item["id"],
						"output_index": idx, "content_index": partIdx, "part": part,
					},
				)
			}
		}
		events = append(events, map[string]any{
			"type":         "response.output_item.done",
			"output_index": idx,
			"item":         item,
		})
	}
	events = append(events, map[string]any{"type": "response.completed", "response": value})

	var buf bytes.Buffer
	for _, ev := range events {
		b, err := json.Marshal(ev)
		if err != nil {
			return err
		}
		buf.WriteString("event: ")
		buf.WriteString(ev["type"].(string))
		buf.WriteString("\ndata: ")
		buf.Write(b)
		buf.WriteString("\n\n")
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)
	_, err = w.Write(buf.Bytes())
	return err
}

func (g *InferenceGate) writeAnthropicSSE(w http.ResponseWriter, value map[string]any) error {
	contentRaw, _ := value["content"].([]any)
	hasText := len(contentRaw) > 0
	hasTool := false
	for _, rawPart := range contentRaw {
		part, ok := rawPart.(map[string]any)
		if !ok || part["type"] != "text" {
			hasTool = true
			break
		}
	}
	safety, err := gatepolicy.ClassifyResponseSafety(true, hasText, hasTool)
	if err != nil || safety != gatepolicy.PayloadSafetySafeTextOnly {
		return errors.New("non-text response")
	}

	startMsg := cloneMap(value)
	startMsg["content"] = []any{}
	startMsg["stop_reason"] = nil
	events := []map[string]any{
		{"type": "message_start", "message": startMsg},
	}
	for idx, rawPart := range contentRaw {
		part := rawPart.(map[string]any)
		text, _ := part["text"].(string)
		events = append(events,
			map[string]any{"type": "content_block_start", "index": idx, "content_block": map[string]any{"type": "text", "text": ""}},
			map[string]any{"type": "content_block_delta", "index": idx, "delta": map[string]any{"type": "text_delta", "text": text}},
			map[string]any{"type": "content_block_stop", "index": idx},
		)
	}
	usage := value["usage"]
	if usage == nil {
		usage = map[string]any{"output_tokens": 0}
	}
	events = append(events,
		map[string]any{"type": "message_delta", "delta": map[string]any{"stop_reason": "end_turn", "stop_sequence": nil}, "usage": usage},
		map[string]any{"type": "message_stop"},
	)

	var buf bytes.Buffer
	for _, ev := range events {
		b, err := json.Marshal(ev)
		if err != nil {
			return err
		}
		buf.WriteString("event: ")
		buf.WriteString(ev["type"].(string))
		buf.WriteString("\ndata: ")
		buf.Write(b)
		buf.WriteString("\n\n")
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)
	_, err = w.Write(buf.Bytes())
	return err
}

func (g *InferenceGate) writeChatSSE(w http.ResponseWriter, value map[string]any) error {
	choices, _ := value["choices"].([]any)
	hasText := false
	hasTool := false
	var content any
	if len(choices) == 1 {
		if ch, ok := choices[0].(map[string]any); ok {
			if msg, ok := ch["message"].(map[string]any); ok {
				if tc, exists := msg["tool_calls"]; exists && tc != nil {
					if arr, ok := tc.([]any); !ok || len(arr) > 0 {
						hasTool = true
					}
				}
				if fc, exists := msg["function_call"]; exists && fc != nil {
					hasTool = true
				}
				content = msg["content"]
				hasText = !hasTool
			}
		}
	}
	safety, err := gatepolicy.ClassifyResponseSafety(true, hasText, hasTool)
	if err != nil || safety != gatepolicy.PayloadSafetySafeTextOnly {
		return errors.New("non-text response")
	}

	id, _ := value["id"].(string)
	if id == "" {
		id = "comlink"
	}
	usage := value["usage"]
	if usage == nil {
		usage = map[string]any{}
	}
	chunks := []map[string]any{
		{
			"id":      id,
			"object":  "chat.completion.chunk",
			"created": 0,
			"model":   g.config.Model,
			"choices": []map[string]any{
				{"index": 0, "delta": map[string]any{"role": "assistant", "content": content}, "finish_reason": nil},
			},
		},
		{
			"id":      id,
			"object":  "chat.completion.chunk",
			"created": 0,
			"model":   g.config.Model,
			"choices": []map[string]any{
				{"index": 0, "delta": map[string]any{}, "finish_reason": "stop"},
			},
			"usage": usage,
		},
	}

	var buf bytes.Buffer
	for _, chunk := range chunks {
		b, err := json.Marshal(chunk)
		if err != nil {
			return err
		}
		buf.WriteString("data: ")
		buf.Write(b)
		buf.WriteString("\n\n")
	}
	buf.WriteString("data: [DONE]\n\n")
	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)
	_, err = w.Write(buf.Bytes())
	return err
}

func cloneMap(src map[string]any) map[string]any {
	out := make(map[string]any, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}
