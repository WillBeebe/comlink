package adapter

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/WillBeebe/comlink/adapter/gatepolicy"
)

const (
	// DefaultAdaBaseURL is the default base URL for the Ada API.
	DefaultAdaBaseURL = "https://ada.containerlabs.io/v1"
	// EnvAdaBaseURL overrides DefaultAdaBaseURL when set.
	EnvAdaBaseURL = "ADA_BASE_URL"
	// EnvAdaAPIKey supplies the Bearer token for the Ada API when set.
	EnvAdaAPIKey = "ADA_API_KEY"

	maxAdaResponseBytes = 262144
	maxAdaRequestBytes  = 1048576
	maxKeyFileBytes     = 8192
)

// AdaConfig configures first-class access to the Ada API.
type AdaConfig struct {
	BaseURL    string
	APIKey     string
	APIKeyFile string
	Model      string
	MaxTokens  int
	Timeout    time.Duration
	HTTPClient *http.Client
}

// ResolveAdaBaseURL returns the configured Ada API base URL, falling back to
// ADA_BASE_URL and then DefaultAdaBaseURL ("https://ada.containerlabs.io/v1").
func ResolveAdaBaseURL(override string) string {
	raw := strings.TrimSpace(override)
	if raw == "" {
		raw = strings.TrimSpace(os.Getenv(EnvAdaBaseURL))
	}
	if raw == "" {
		raw = DefaultAdaBaseURL
	}
	raw = strings.TrimRight(raw, "/")
	if !strings.HasSuffix(raw, "/v1") {
		raw += "/v1"
	}
	return raw
}

// ResolveAdaAPIKey resolves the Ada API Bearer key from an explicit override,
// a private (0600) key file, or ADA_API_KEY.
func ResolveAdaAPIKey(override, keyFile string) (string, error) {
	if k := strings.TrimSpace(override); k != "" {
		return k, nil
	}
	if strings.TrimSpace(keyFile) != "" {
		return readPrivateKeyFile(keyFile)
	}
	if k := strings.TrimSpace(os.Getenv(EnvAdaAPIKey)); k != "" {
		return k, nil
	}
	return "", errors.New("ADA_API_KEY or private api_key_file is required")
}

func readPrivateKeyFile(path string) (string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", errors.New("private key file unavailable")
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || info.Size() <= 0 || info.Size() > maxKeyFileBytes {
		return "", errors.New("private key file must be chmod 600 and at most 8192 bytes")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", errors.New("failed to read private key file")
	}
	key := strings.TrimSpace(string(raw))
	if key == "" {
		return "", errors.New("private key file is empty")
	}
	return key, nil
}

// ValidateProviderURL verifies that rawURL is HTTPS or loopback HTTP with no
// credentials, query, or fragment using the compiled Fari gatepolicy.
func ValidateProviderURL(rawURL string) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return errors.New("HTTPS or loopback provider required")
	}
	host := u.Hostname()
	var scheme gatepolicy.UrlScheme
	switch u.Scheme {
	case "https":
		scheme = gatepolicy.UrlSchemeHttpsScheme
	case "http":
		if host == "localhost" || host == "127.0.0.1" || host == "::1" {
			scheme = gatepolicy.UrlSchemeLoopbackHttpScheme
		} else {
			scheme = gatepolicy.UrlSchemeUnsafeScheme
		}
	default:
		scheme = gatepolicy.UrlSchemeUnsafeScheme
	}
	hasHost := host != ""
	hasCreds := u.User != nil
	hasQueryOrFrag := u.RawQuery != "" || u.Fragment != ""
	allowed, perr := gatepolicy.ProviderUrlAllowed(scheme, hasHost, hasCreds, hasQueryOrFrag)
	if perr != nil || !allowed {
		return errors.New("HTTPS or loopback provider required")
	}
	return nil
}

func newNoRedirectClient(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy: nil, // Never leak bearer credentials or speech through ambient proxies.
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("redirects refused")
		},
	}
}

// AdaClient is a bounded, redirect-refusing client for the Ada API supporting
// /v1/chat/completions, /v1/responses, /v1/models, and /v1/fari/stream.
type AdaClient struct {
	BaseURL   string
	Model     string
	MaxTokens int
	apiKey    string
	client    *http.Client
}

// NewAdaClient validates configuration and returns a ready AdaClient.
func NewAdaClient(cfg AdaConfig) (*AdaClient, error) {
	baseURL := ResolveAdaBaseURL(cfg.BaseURL)
	if err := ValidateProviderURL(baseURL); err != nil {
		return nil, err
	}
	key, err := ResolveAdaAPIKey(cfg.APIKey, cfg.APIKeyFile)
	if err != nil {
		return nil, err
	}
	maxTokens := cfg.MaxTokens
	if maxTokens <= 0 {
		maxTokens = 512
	}
	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = newNoRedirectClient(cfg.Timeout)
	}
	return &AdaClient{
		BaseURL:   baseURL,
		Model:     cfg.Model,
		MaxTokens: maxTokens,
		apiKey:    key,
		client:    httpClient,
	}, nil
}

// AdaModel represents one model returned by GET /v1/models.
type AdaModel struct {
	ID      string `json:"id"`
	Object  string `json:"object,omitempty"`
	OwnedBy string `json:"owned_by,omitempty"`
}

// AdaModelsResponse is the response envelope for GET /v1/models.
type AdaModelsResponse struct {
	Object string     `json:"object"`
	Data   []AdaModel `json:"data"`
}

// AdaChatMessage is a single chat turn message.
type AdaChatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// AdaChatRequest is a tool-free request for POST /v1/chat/completions.
type AdaChatRequest struct {
	Model     string           `json:"model"`
	Messages  []AdaChatMessage `json:"messages"`
	MaxTokens int              `json:"max_tokens,omitempty"`
}

// AdaChatChoice is one choice from POST /v1/chat/completions.
type AdaChatChoice struct {
	Index        int    `json:"index"`
	FinishReason string `json:"finish_reason,omitempty"`
	Message      struct {
		Role         string `json:"role"`
		Content      string `json:"content"`
		ToolCalls    []any  `json:"tool_calls,omitempty"`
		FunctionCall any    `json:"function_call,omitempty"`
	} `json:"message"`
}

// AdaChatResponse is the validated response from POST /v1/chat/completions.
type AdaChatResponse struct {
	ID      string          `json:"id"`
	Object  string          `json:"object"`
	Model   string          `json:"model"`
	Choices []AdaChatChoice `json:"choices"`
	Usage   map[string]any  `json:"usage,omitempty"`
}

// AdaResponsesRequest is a tool-free request for POST /v1/responses.
type AdaResponsesRequest struct {
	Model           string `json:"model"`
	Input           any    `json:"input"`
	MaxOutputTokens int    `json:"max_output_tokens,omitempty"`
}

// AdaResponsesOutputPart represents one content part inside a responses message.
type AdaResponsesOutputPart struct {
	Type string `json:"type"`
	Text string `json:"text,omitempty"`
}

// AdaResponsesOutputItem represents one output item from POST /v1/responses.
type AdaResponsesOutputItem struct {
	ID      string                   `json:"id,omitempty"`
	Type    string                   `json:"type"`
	Role    string                   `json:"role,omitempty"`
	Status  string                   `json:"status,omitempty"`
	Content []AdaResponsesOutputPart `json:"content,omitempty"`
}

// AdaResponsesResponse is the validated response from POST /v1/responses.
type AdaResponsesResponse struct {
	ID     string                   `json:"id"`
	Object string                   `json:"object"`
	Status string                   `json:"status"`
	Model  string                   `json:"model"`
	Output []AdaResponsesOutputItem `json:"output"`
	Usage  map[string]any           `json:"usage,omitempty"`
}

// AdaFariStreamRequest is a request for POST /v1/fari/stream.
type AdaFariStreamRequest struct {
	Model      string           `json:"model"`
	Messages   []AdaChatMessage `json:"messages"`
	MaxTokens  int              `json:"max_tokens,omitempty"`
	FariFormat string           `json:"fari_format,omitempty"` // "" | "text" | "tokens"
}

// AdaFariEvent is a single SSE event parsed from POST /v1/fari/stream.
type AdaFariEvent struct {
	Event string `json:"event"`
	Data  string `json:"data"`
}

func (c *AdaClient) endpoint(route string) string {
	return strings.TrimRight(c.BaseURL, "/") + strings.TrimPrefix(route, "/v1")
}

func (c *AdaClient) newRequest(ctx context.Context, method, route string, body []byte) (*http.Request, error) {
	if len(body) > maxAdaRequestBytes {
		return nil, errors.New("ada request exceeds size limit")
	}
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.endpoint(route), reader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.apiKey)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return req, nil
}

func readBounded(r io.Reader, limit int64) ([]byte, bool, error) {
	raw, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, false, err
	}
	if int64(len(raw)) > limit {
		return nil, false, nil
	}
	return raw, true, nil
}

// ListModels queries GET /v1/models with Bearer auth.
func (c *AdaClient) ListModels(ctx context.Context) (*AdaModelsResponse, error) {
	allowed, err := gatepolicy.RouteAllowed(gatepolicy.ProtocolAda, gatepolicy.HttpMethodGet, gatepolicy.RouteKindModelsRoute)
	if err != nil || !allowed {
		return nil, errors.New("ada models route denied by policy")
	}
	req, err := c.newRequest(ctx, http.MethodGet, "/v1/models", nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, errors.New("ada models request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ada models request returned status %d", resp.StatusCode)
	}
	raw, withinLimit, err := readBounded(resp.Body, maxAdaResponseBytes)
	if err != nil || !withinLimit {
		return nil, errors.New("ada models response size limit exceeded")
	}
	var out AdaModelsResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, errors.New("invalid ada models response")
	}
	return &out, nil
}

// ChatCompletions invokes POST /v1/chat/completions with tool-free enforcement.
func (c *AdaClient) ChatCompletions(ctx context.Context, req AdaChatRequest) (*AdaChatResponse, error) {
	allowed, err := gatepolicy.RouteAllowed(gatepolicy.ProtocolAda, gatepolicy.HttpMethodPost, gatepolicy.RouteKindChatCompletions)
	if err != nil || !allowed {
		return nil, errors.New("ada chat route denied by policy")
	}
	model := req.Model
	if model == "" {
		model = c.Model
	}
	if model == "" {
		return nil, errors.New("explicit model required")
	}
	maxTokens := req.MaxTokens
	if maxTokens <= 0 {
		maxTokens = c.MaxTokens
	}
	payload := map[string]any{
		"model":       model,
		"messages":    req.Messages,
		"max_tokens":  maxTokens,
		"stream":      false,
		"tools":       []any{},
		"tool_choice": "none",
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	httpReq, err := c.newRequest(ctx, http.MethodPost, "/v1/chat/completions", encoded)
	if err != nil {
		return nil, err
	}
	resp, err := c.client.Do(httpReq)
	if err != nil {
		return nil, errors.New("ada chat completions request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ada chat completions returned status %d", resp.StatusCode)
	}
	raw, withinLimit, err := readBounded(resp.Body, maxAdaResponseBytes)
	if err != nil {
		return nil, errors.New("ada chat completions read failed")
	}
	var out AdaChatResponse
	hasText := false
	hasTool := false
	if withinLimit {
		if err := json.Unmarshal(raw, &out); err != nil {
			return nil, errors.New("invalid ada chat completions response")
		}
		if len(out.Choices) == 1 {
			msg := out.Choices[0].Message
			hasTool = len(msg.ToolCalls) > 0 || msg.FunctionCall != nil
			hasText = !hasTool
		}
	}
	safety, perr := gatepolicy.ClassifyResponseSafety(withinLimit, hasText, hasTool)
	if perr != nil || safety != gatepolicy.PayloadSafetySafeTextOnly {
		return nil, errors.New("ada chat completions response refused by safety policy")
	}
	return &out, nil
}

// Responses invokes POST /v1/responses with tool-free and store=false enforcement.
func (c *AdaClient) Responses(ctx context.Context, req AdaResponsesRequest) (*AdaResponsesResponse, error) {
	allowed, err := gatepolicy.RouteAllowed(gatepolicy.ProtocolAda, gatepolicy.HttpMethodPost, gatepolicy.RouteKindResponsesRoute)
	if err != nil || !allowed {
		return nil, errors.New("ada responses route denied by policy")
	}
	model := req.Model
	if model == "" {
		model = c.Model
	}
	if model == "" {
		return nil, errors.New("explicit model required")
	}
	maxOut := req.MaxOutputTokens
	if maxOut <= 0 {
		maxOut = c.MaxTokens
	}
	payload := map[string]any{
		"model":             model,
		"input":             req.Input,
		"max_output_tokens": maxOut,
		"stream":            false,
		"store":             false,
		"tools":             []any{},
		"tool_choice":       "none",
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	httpReq, err := c.newRequest(ctx, http.MethodPost, "/v1/responses", encoded)
	if err != nil {
		return nil, err
	}
	resp, err := c.client.Do(httpReq)
	if err != nil {
		return nil, errors.New("ada responses request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ada responses returned status %d", resp.StatusCode)
	}
	raw, withinLimit, err := readBounded(resp.Body, maxAdaResponseBytes)
	if err != nil {
		return nil, errors.New("ada responses read failed")
	}
	var out AdaResponsesResponse
	hasText := false
	hasTool := false
	if withinLimit {
		if err := json.Unmarshal(raw, &out); err != nil {
			return nil, errors.New("invalid ada responses response")
		}
		if len(out.Output) > 0 {
			hasText = true
			for _, item := range out.Output {
				if item.Type != "message" && item.Type != "reasoning" {
					hasTool = true
					break
				}
				if item.Type == "message" {
					for _, part := range item.Content {
						if part.Type != "output_text" {
							hasTool = true
							break
						}
					}
				}
			}
		}
	}
	safety, perr := gatepolicy.ClassifyResponseSafety(withinLimit, hasText, hasTool)
	if perr != nil || safety != gatepolicy.PayloadSafetySafeTextOnly {
		return nil, errors.New("ada responses output refused by safety policy")
	}
	return &out, nil
}

// FariStream invokes POST /v1/fari/stream and parses SSE frame events up to the
// response byte limit.
func (c *AdaClient) FariStream(ctx context.Context, req AdaFariStreamRequest, onEvent func(AdaFariEvent) error) ([]AdaFariEvent, error) {
	allowed, err := gatepolicy.RouteAllowed(gatepolicy.ProtocolAda, gatepolicy.HttpMethodPost, gatepolicy.RouteKindFariStreamRoute)
	if err != nil || !allowed {
		return nil, errors.New("ada fari stream route denied by policy")
	}
	model := req.Model
	if model == "" {
		model = c.Model
	}
	if model == "" {
		return nil, errors.New("explicit model required")
	}
	if req.FariFormat != "" && req.FariFormat != "text" && req.FariFormat != "tokens" {
		return nil, errors.New("unsupported fari_format")
	}
	maxTokens := req.MaxTokens
	if maxTokens <= 0 {
		maxTokens = c.MaxTokens
	}
	payload := map[string]any{
		"model":      model,
		"messages":   req.Messages,
		"max_tokens": maxTokens,
		"tools":      []any{},
	}
	if req.FariFormat != "" {
		payload["fari_format"] = req.FariFormat
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	httpReq, err := c.newRequest(ctx, http.MethodPost, "/v1/fari/stream", encoded)
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Accept", "text/event-stream")
	resp, err := c.client.Do(httpReq)
	if err != nil {
		return nil, errors.New("ada fari stream request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ada fari stream returned status %d", resp.StatusCode)
	}
	return parseFariSSE(resp.Body, maxAdaResponseBytes, onEvent)
}

func parseFariSSE(r io.Reader, maxBytes int64, onEvent func(AdaFariEvent) error) ([]AdaFariEvent, error) {
	limited := io.LimitReader(r, maxBytes+1)
	scanner := bufio.NewScanner(limited)
	scanner.Buffer(make([]byte, 0, 16384), int(maxBytes)+1)
	var total int64
	var events []AdaFariEvent
	var curEvent string
	var dataLines []string

	flush := func() error {
		if curEvent == "" && len(dataLines) == 0 {
			return nil
		}
		ev := AdaFariEvent{
			Event: curEvent,
			Data:  strings.Join(dataLines, "\n"),
		}
		curEvent = ""
		dataLines = nil
		if ev.Event == "" {
			ev.Event = "message"
		}
		events = append(events, ev)
		if onEvent != nil {
			return onEvent(ev)
		}
		return nil
	}

	for scanner.Scan() {
		line := scanner.Text()
		total += int64(len(line)) + 1
		if total > maxBytes {
			return nil, errors.New("fari stream exceeded size limit")
		}
		if line == "" {
			if err := flush(); err != nil {
				return nil, err
			}
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		if strings.HasPrefix(line, "event:") {
			curEvent = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
		} else if strings.HasPrefix(line, "data:") {
			dataLines = append(dataLines, strings.TrimSpace(strings.TrimPrefix(line, "data:")))
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if err := flush(); err != nil {
		return nil, err
	}
	if len(events) == 0 {
		return nil, errors.New("empty fari stream")
	}
	return events, nil
}
