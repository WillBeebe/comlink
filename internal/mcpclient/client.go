package mcpclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	protocolVersionHeader = "Mcp-Protocol-Version"
	sessionIDHeader       = "Mcp-Session-Id"
	lastEventIDHeader     = "Last-Event-ID"

	latestProtocolVersion   = "2025-06-18"
	protocolVersion20251125 = "2025-11-25"
	protocolVersion20250326 = "2025-03-26"
	protocolVersion20241105 = "2024-11-05"

	defaultMaxRetries   = 5
	reconnectGrowFactor = 1.5
	reconnectMaxDelay   = 30 * time.Second
	deleteTimeout       = 5 * time.Second
)

var (
	// reconnectInitialDelay matches go-sdk v1.4.1 (mutable for unit tests).
	reconnectInitialDelay = 1 * time.Second

	supportedProtocolVersions = []string{
		protocolVersion20251125,
		latestProtocolVersion,
		protocolVersion20250326,
		protocolVersion20241105,
	}

	// ErrSessionMissing indicates the server reported HTTP 404 for the session,
	// so Close skips sending a redundant DELETE request.
	ErrSessionMissing = errors.New("session not found")

	// ErrSessionClosed indicates the local session has already been closed.
	ErrSessionClosed = errors.New("session closed")
)

// ClientInfo identifies the MCP client in initialize params.
type ClientInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// Config configures a Streamable HTTP MCP client session.
type Config struct {
	Endpoint         string
	HTTPClient       *http.Client
	ClientInfo       ClientInfo
	ProtocolVersion  string
	KeepAlive        time.Duration
	MaxStreamRetries int
	OnLog            func(context.Context, LoggingMessage)
}

// HTTPError captures a non-2xx HTTP response returned by the MCP endpoint.
type HTTPError struct {
	StatusCode int
	Summary    string
	Err        error
}

func (e *HTTPError) Error() string {
	if e == nil {
		return ""
	}
	text := http.StatusText(e.StatusCode)
	if text == "" {
		text = fmt.Sprintf("HTTP %d", e.StatusCode)
	}
	if e.Err != nil {
		if e.Summary != "" {
			return fmt.Sprintf("%s: %s: %v", e.Summary, text, e.Err)
		}
		return fmt.Sprintf("%s: %v", text, e.Err)
	}
	if e.Summary != "" {
		return fmt.Sprintf("%s: %s", e.Summary, text)
	}
	return text
}

func (e *HTTPError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// Session is an active Streamable HTTP MCP client session.
type Session struct {
	url        string
	client     *http.Client
	ctx        context.Context
	cancel     context.CancelFunc
	maxRetries int
	onLog      func(context.Context, LoggingMessage)

	nextID atomic.Int64

	closeOnce sync.Once
	closeErr  error

	mu              sync.Mutex
	keepaliveCancel context.CancelFunc
	terminated      bool
	terminalErr     error
	done            chan struct{} // closed once when terminated transitions false -> true
	sessionID       string
	protocolVersion string
	activeBodies    map[io.Closer]struct{}
}

// Connect performs MCP initialize, starts the standalone SSE GET listener
// (allowing 405 Method Not Allowed on stateless endpoints), sends
// notifications/initialized without an ID, and optionally starts keepalive pings.
func Connect(ctx context.Context, cfg Config) (*Session, error) {
	if strings.TrimSpace(cfg.Endpoint) == "" {
		return nil, errors.New("mcpclient: endpoint required")
	}
	if strings.TrimSpace(cfg.ClientInfo.Name) == "" {
		return nil, errors.New("mcpclient: client name required")
	}
	client := cfg.HTTPClient
	if client == nil {
		client = http.DefaultClient
	}
	maxRetries := cfg.MaxStreamRetries
	if maxRetries == 0 {
		maxRetries = defaultMaxRetries
	} else if maxRetries < 0 {
		maxRetries = 0
	}
	protoVersion := cfg.ProtocolVersion
	if protoVersion == "" {
		protoVersion = latestProtocolVersion
	}

	connCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	// Bridge caller cancellation onto connCtx only for the handshake (including
	// the synchronous initial GET). Disarm before returning a live Session so
	// subsequent cancellation of Connect's ctx does not tear down the SSE stream.
	stopHandshakeCancel := context.AfterFunc(ctx, cancel)
	defer func() {
		if stopHandshakeCancel != nil {
			stopHandshakeCancel()
		}
	}()
	s := &Session{
		url:          cfg.Endpoint,
		client:       client,
		ctx:          connCtx,
		cancel:       cancel,
		maxRetries:   maxRetries,
		onLog:        cfg.OnLog,
		done:         make(chan struct{}),
		activeBodies: make(map[io.Closer]struct{}),
	}

	initParams := struct {
		ProtocolVersion string `json:"protocolVersion"`
		Capabilities    struct {
			Roots struct {
				ListChanged bool `json:"listChanged"`
			} `json:"roots"`
		} `json:"capabilities"`
		ClientInfo ClientInfo `json:"clientInfo"`
	}{
		ProtocolVersion: protoVersion,
		ClientInfo:      cfg.ClientInfo,
	}
	initParams.Capabilities.Roots.ListChanged = true

	rawInit, err := s.call(ctx, "initialize", initParams)
	if err != nil {
		_ = s.Close()
		return nil, err
	}
	initRes, err := decodeInitializeResult(rawInit)
	if err != nil {
		_ = s.Close()
		return nil, err
	}
	if !slices.Contains(supportedProtocolVersions, initRes.ProtocolVersion) {
		_ = s.Close()
		return nil, fmt.Errorf("unsupported protocol version: %q", initRes.ProtocolVersion)
	}
	s.mu.Lock()
	s.protocolVersion = initRes.ProtocolVersion
	s.mu.Unlock()

	s.connectStandaloneSSE()
	if err := ctx.Err(); err != nil {
		_ = s.Close()
		return nil, err
	}

	if err := s.notify(ctx, "notifications/initialized", struct{}{}); err != nil {
		_ = s.Close()
		return nil, err
	}

	if !stopHandshakeCancel() {
		_ = s.Close()
		return nil, ctx.Err()
	}
	stopHandshakeCancel = nil

	if cfg.KeepAlive > 0 {
		s.startKeepalive(cfg.KeepAlive)
	}
	return s, nil
}

// ID returns the server-assigned Mcp-Session-Id header value, or "".
func (s *Session) ID() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sessionID
}

// SetLoggingLevel invokes logging/setLevel with the requested level.
func (s *Session) SetLoggingLevel(ctx context.Context, level string) error {
	_, err := s.call(ctx, "logging/setLevel", struct {
		Level string `json:"level"`
	}{Level: level})
	return err
}

// CallTool invokes tools/call and returns raw structured content, ordered text
// parts, and IsError without retrying after unknown delivery.
func (s *Session) CallTool(ctx context.Context, name string, args any) (*CallToolResult, error) {
	params := struct {
		Name      string `json:"name"`
		Arguments any    `json:"arguments,omitempty"`
	}{
		Name:      name,
		Arguments: args,
	}
	raw, err := s.call(ctx, "tools/call", params)
	if err != nil {
		return nil, err
	}
	return decodeCallToolResult(raw)
}

// Ping invokes the MCP ping method.
func (s *Session) Ping(ctx context.Context) error {
	_, err := s.call(ctx, "ping", struct{}{})
	return err
}

// Wait blocks until the session terminates (via failure or Close) and returns
// the single sticky terminal outcome (nil for graceful Close).
func (s *Session) Wait() error {
	<-s.done
	return s.getFailure()
}

// Close seals a graceful (nil) terminal outcome if the session has not already
// failed, stops keepalive and active reads/timers, and issues at most one
// bounded 5-second DELETE (unless the server already returned 404).
// Close is idempotent and does not hold session locks across callbacks or I/O.
func (s *Session) Close() error {
	// Seal the terminal outcome before canceling keepalive or awaiting DELETE
	// so shutdown-induced errors cannot overwrite a graceful Close, while any
	// prior real failure remains permanently sticky.
	s.terminate(nil)

	s.closeOnce.Do(func() {
		sid := s.ID()
		skipDelete := errors.Is(s.getFailure(), ErrSessionMissing) || sid == ""
		if !skipDelete {
			delCtx, delCancel := context.WithTimeout(context.WithoutCancel(s.ctx), deleteTimeout)
			req, err := http.NewRequestWithContext(delCtx, http.MethodDelete, s.url, nil)
			if err != nil {
				s.closeErr = err
			} else {
				s.setMCPHeaders(req)
				resp, err := s.client.Do(req)
				if err != nil {
					s.closeErr = err
				} else if resp != nil && resp.Body != nil {
					_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
					_ = resp.Body.Close()
				}
			}
			delCancel()
		}
	})
	return s.closeErr
}

func (s *Session) startKeepalive(interval time.Duration) {
	kctx, cancel := context.WithCancel(context.Background())
	s.mu.Lock()
	if s.terminated {
		s.mu.Unlock()
		cancel()
		return
	}
	s.keepaliveCancel = cancel
	s.mu.Unlock()
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-kctx.Done():
				return
			case <-s.ctx.Done():
				return
			case <-ticker.C:
				pctx, pcancel := context.WithTimeout(kctx, interval/2)
				err := s.Ping(pctx)
				pcancel()
				if err != nil {
					if kctx.Err() != nil || s.isClosed() {
						return
					}
					s.fail(err)
					_ = s.Close()
					return
				}
			}
		}
	}()
}

func (s *Session) terminate(err error) bool {
	s.mu.Lock()
	if s.terminated {
		s.mu.Unlock()
		return false
	}
	s.terminated = true
	s.terminalErr = err
	kaCancel := s.keepaliveCancel
	close(s.done)
	s.mu.Unlock()
	if kaCancel != nil {
		kaCancel()
	}
	s.cancel()
	s.closeActiveBodies()
	return true
}

func (s *Session) fail(err error) {
	if err == nil {
		return
	}
	s.terminate(err)
}

func (s *Session) getFailure() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.terminalErr
}

func (s *Session) isClosed() bool {
	select {
	case <-s.done:
		return true
	default:
		return false
	}
}

func (s *Session) trackBody(body io.Closer) {
	if body == nil {
		return
	}
	s.mu.Lock()
	if s.terminated || s.ctx.Err() != nil {
		s.mu.Unlock()
		_ = body.Close()
		return
	}
	s.activeBodies[body] = struct{}{}
	s.mu.Unlock()
}

func (s *Session) untrackBody(body io.Closer) {
	if body == nil {
		return
	}
	s.mu.Lock()
	delete(s.activeBodies, body)
	s.mu.Unlock()
}

func (s *Session) closeActiveBodies() {
	s.mu.Lock()
	bodies := make([]io.Closer, 0, len(s.activeBodies))
	for b := range s.activeBodies {
		bodies = append(bodies, b)
		delete(s.activeBodies, b)
	}
	s.mu.Unlock()
	for _, b := range bodies {
		_ = b.Close()
	}
}

func (s *Session) setMCPHeaders(req *http.Request) {
	s.mu.Lock()
	pv := s.protocolVersion
	sid := s.sessionID
	s.mu.Unlock()
	if pv != "" {
		req.Header.Set(protocolVersionHeader, pv)
	}
	if sid != "" {
		req.Header.Set(sessionIDHeader, sid)
	}
}

func (s *Session) recordSessionID(resp *http.Response) error {
	sid := resp.Header.Get(sessionIDHeader)
	if sid == "" {
		return nil
	}
	s.mu.Lock()
	had := s.sessionID
	if had == "" {
		s.sessionID = sid
	}
	s.mu.Unlock()
	if had != "" && had != sid {
		return fmt.Errorf("mismatching session IDs %q and %q", had, sid)
	}
	return nil
}

func (s *Session) checkResponse(summary string, resp *http.Response) error {
	if resp.StatusCode == http.StatusNotFound {
		return &HTTPError{
			StatusCode: resp.StatusCode,
			Summary:    fmt.Sprintf("%s (session ID: %v)", summary, s.ID()),
			Err:        ErrSessionMissing,
		}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return &HTTPError{
			StatusCode: resp.StatusCode,
			Summary:    summary,
		}
	}
	return nil
}

func isTransientHTTPStatus(statusCode int) bool {
	switch statusCode {
	case http.StatusInternalServerError,
		http.StatusBadGateway,
		http.StatusServiceUnavailable,
		http.StatusGatewayTimeout,
		http.StatusTooManyRequests:
		return true
	}
	return false
}

func mediaType(contentType string) string {
	return strings.TrimSpace(strings.SplitN(contentType, ";", 2)[0])
}

func (s *Session) newCallContext(ctx context.Context) (context.Context, func()) {
	callCtx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(s.ctx, cancel)
	return callCtx, func() {
		stop()
		cancel()
	}
}

func (s *Session) newPOSTRequest(ctx context.Context, data []byte) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.url, bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	// Clear GetBody installed by http.NewRequestWithContext for *bytes.Reader.
	// With ContentLength > 0 and GetBody == nil, net/http will not replay POST
	// bodies across 307/308 redirects (even with a default http.Client) or treat
	// the request as replayable during transport retries.
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	s.setMCPHeaders(req)
	return req, nil
}

func (s *Session) notify(ctx context.Context, method string, params any) error {
	if err := s.getFailure(); err != nil {
		return err
	}
	if s.isClosed() {
		return ErrSessionClosed
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	data, err := json.Marshal(rpcNotification{
		JSONRPC: jsonrpcVersion,
		Method:  method,
		Params:  params,
	})
	if err != nil {
		return fmt.Errorf("sending %q: %w", method, err)
	}

	callCtx, done := s.newCallContext(ctx)
	defer done()

	req, err := s.newPOSTRequest(callCtx, data)
	if err != nil {
		return fmt.Errorf("sending %q: %w", method, err)
	}

	resp, err := s.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if f := s.getFailure(); f != nil {
			return f
		}
		if s.isClosed() {
			return ErrSessionClosed
		}
		return fmt.Errorf("sending %q: %w", method, err)
	}
	defer resp.Body.Close()

	summary := fmt.Sprintf("sending %q", method)
	if err := s.checkResponse(summary, resp); err != nil {
		if !isTransientHTTPStatus(resp.StatusCode) {
			s.fail(err)
		}
		return err
	}
	if err := s.recordSessionID(resp); err != nil {
		s.fail(err)
		return err
	}
	return nil
}

func (s *Session) call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	if err := s.getFailure(); err != nil {
		return nil, err
	}
	if s.isClosed() {
		return nil, ErrSessionClosed
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	id := s.nextID.Add(1)
	data, err := json.Marshal(rpcRequest{
		JSONRPC: jsonrpcVersion,
		ID:      id,
		Method:  method,
		Params:  params,
	})
	if err != nil {
		return nil, fmt.Errorf("sending %q: %w", method, err)
	}

	callCtx, done := s.newCallContext(ctx)
	defer done()

	req, err := s.newPOSTRequest(callCtx, data)
	if err != nil {
		return nil, fmt.Errorf("sending %q: %w", method, err)
	}

	// Never replay POST requests after unknown delivery outcome.
	resp, err := s.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if f := s.getFailure(); f != nil {
			return nil, f
		}
		if s.isClosed() {
			return nil, ErrSessionClosed
		}
		return nil, fmt.Errorf("sending %q: %w", method, err)
	}

	summary := fmt.Sprintf("sending %q", method)
	if err := s.checkResponse(summary, resp); err != nil {
		_ = resp.Body.Close()
		if !isTransientHTTPStatus(resp.StatusCode) {
			s.fail(err)
		}
		return nil, err
	}
	if err := s.recordSessionID(resp); err != nil {
		_ = resp.Body.Close()
		s.fail(err)
		return nil, err
	}

	ct := mediaType(resp.Header.Get("Content-Type"))
	switch ct {
	case "application/json":
		return s.handleJSONResponse(ctx, summary, resp, id)
	case "text/event-stream":
		return s.handleCallSSE(callCtx, ctx, summary, resp, id)
	default:
		_ = resp.Body.Close()
		return nil, fmt.Errorf("%s: unsupported content type %q", summary, ct)
	}
}

func (s *Session) handleJSONResponse(ctx context.Context, summary string, resp *http.Response, wantID int64) (json.RawMessage, error) {
	s.trackBody(resp.Body)
	body, err := io.ReadAll(resp.Body)
	s.untrackBody(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if f := s.getFailure(); f != nil {
			return nil, f
		}
		if s.isClosed() {
			return nil, ErrSessionClosed
		}
		err = fmt.Errorf("%s: failed to read body: %w", summary, err)
		s.fail(err)
		return nil, err
	}
	msg, err := decodeIncomingMessage(body)
	if err != nil {
		err = fmt.Errorf("%s: failed to decode response: %w", summary, err)
		s.fail(err)
		return nil, err
	}
	if !msg.isResponse {
		err = fmt.Errorf("%s: expected jsonrpc response, got method %q", summary, msg.method)
		s.fail(err)
		return nil, err
	}
	if !matchRPCID(msg.idRaw, wantID) {
		err = fmt.Errorf("%s: mismatched rpc id got %s want %d", summary, string(msg.idRaw), wantID)
		s.fail(err)
		return nil, err
	}
	if msg.hasError {
		return nil, msg.rpcErr
	}
	return msg.result, nil
}

func (s *Session) handleCallSSE(callCtx, callerCtx context.Context, summary string, resp *http.Response, wantID int64) (json.RawMessage, error) {
	var prevLastEventID string
	retriesWithoutProgress := 0

	for {
		result, gotResp, rpcErr, lastEventID, reconnectDelay, termErr := s.processSSEStream(callCtx, summary, resp, wantID)
		if termErr != nil {
			if callerCtx.Err() != nil {
				return nil, callerCtx.Err()
			}
			if f := s.getFailure(); f != nil {
				return nil, f
			}
			if s.isClosed() {
				return nil, ErrSessionClosed
			}
			return nil, termErr
		}
		if gotResp {
			if rpcErr != nil {
				return nil, rpcErr
			}
			return result, nil
		}
		// Match go-sdk v1.4.1: without a server-assigned event ID, a dropped
		// POST SSE stream cannot be resumed (and POST is never replayed).
		if lastEventID == "" {
			if callerCtx.Err() != nil {
				return nil, callerCtx.Err()
			}
			if f := s.getFailure(); f != nil {
				return nil, f
			}
			if s.isClosed() {
				return nil, ErrSessionClosed
			}
			return nil, fmt.Errorf("%s: request terminated without response", summary)
		}

		if lastEventID != prevLastEventID {
			retriesWithoutProgress = 0
			prevLastEventID = lastEventID
		} else {
			retriesWithoutProgress++
			if retriesWithoutProgress > s.maxRetries {
				if callerCtx.Err() != nil {
					return nil, callerCtx.Err()
				}
				err := fmt.Errorf("%s: exceeded %d retries without progress (session ID: %v)", summary, s.maxRetries, s.ID())
				s.fail(err)
				return nil, err
			}
		}

		nextResp, err := s.connectSSE(callCtx, lastEventID, reconnectDelay, false)
		if err != nil {
			if callerCtx.Err() != nil {
				return nil, callerCtx.Err()
			}
			if f := s.getFailure(); f != nil {
				return nil, f
			}
			if s.isClosed() {
				return nil, ErrSessionClosed
			}
			err = fmt.Errorf("%s: failed to reconnect (session ID: %v): %w", summary, s.ID(), err)
			s.fail(err)
			return nil, err
		}
		if err := s.checkResponse(summary, nextResp); err != nil {
			_ = nextResp.Body.Close()
			s.fail(err)
			return nil, err
		}
		if err := s.recordSessionID(nextResp); err != nil {
			_ = nextResp.Body.Close()
			s.fail(err)
			return nil, err
		}
		resp = nextResp
	}
}

func (s *Session) connectStandaloneSSE() {
	resp, err := s.connectSSE(s.ctx, "", 0, true)
	if err != nil {
		if s.ctx.Err() == nil {
			s.fail(fmt.Errorf("standalone SSE request failed (session ID: %v): %w", s.ID(), err))
		}
		return
	}
	if resp.StatusCode == http.StatusMethodNotAllowed {
		_ = resp.Body.Close()
		return
	}
	if ct := mediaType(resp.Header.Get("Content-Type")); ct != "text/event-stream" {
		_ = resp.Body.Close()
		return
	}
	if resp.StatusCode >= 400 && resp.StatusCode < 500 {
		// Match go-sdk@v1.4.1 non-strict streamable client (streamable.go:1668-1677):
		// treat initial standalone SSE 4xx responses like 405 Method Not Allowed.
		_ = resp.Body.Close()
		return
	}
	summary := "standalone SSE stream"
	if err := s.checkResponse(summary, resp); err != nil {
		_ = resp.Body.Close()
		s.fail(err)
		return
	}
	if err := s.recordSessionID(resp); err != nil {
		_ = resp.Body.Close()
		s.fail(err)
		return
	}
	if s.ctx.Err() != nil {
		_ = resp.Body.Close()
		return
	}
	go s.handleStandaloneSSE(summary, resp)
}

func (s *Session) handleStandaloneSSE(summary string, resp *http.Response) {
	var prevLastEventID string
	retriesWithoutProgress := 0

	for {
		_, _, _, lastEventID, reconnectDelay, termErr := s.processSSEStream(s.ctx, summary, resp, 0)
		if termErr != nil || s.ctx.Err() != nil || s.isClosed() {
			return
		}

		if lastEventID != "" && lastEventID != prevLastEventID {
			retriesWithoutProgress = 0
			prevLastEventID = lastEventID
		} else {
			retriesWithoutProgress++
			if retriesWithoutProgress > s.maxRetries {
				if s.ctx.Err() == nil {
					s.fail(fmt.Errorf("%s: exceeded %d retries without progress (session ID: %v)", summary, s.maxRetries, s.ID()))
				}
				return
			}
		}

		nextResp, err := s.connectSSE(s.ctx, lastEventID, reconnectDelay, false)
		if err != nil {
			if s.ctx.Err() == nil {
				s.fail(fmt.Errorf("%s: failed to reconnect (session ID: %v): %w", summary, s.ID(), err))
			}
			return
		}
		if err := s.checkResponse(summary, nextResp); err != nil {
			_ = nextResp.Body.Close()
			s.fail(err)
			return
		}
		if err := s.recordSessionID(nextResp); err != nil {
			_ = nextResp.Body.Close()
			s.fail(err)
			return
		}
		resp = nextResp
	}
}

func (s *Session) processSSEStream(
	ctx context.Context,
	summary string,
	resp *http.Response,
	wantID int64,
) (result json.RawMessage, gotResp bool, rpcErr *RPCError, lastEventID string, reconnectDelay time.Duration, termErr error) {
	s.trackBody(resp.Body)
	defer func() {
		s.untrackBody(resp.Body)
		if ctx.Err() == nil && !s.isClosed() && !gotResp && termErr == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		}
		_ = resp.Body.Close()
	}()

	for evt, err := range scanSSE(resp.Body) {
		if err != nil {
			if ctx.Err() != nil {
				return nil, false, nil, "", 0, ctx.Err()
			}
			if errors.Is(err, errMalformedEvent) {
				err = fmt.Errorf("%s: %w", summary, err)
				s.fail(err)
				return nil, false, nil, "", 0, err
			}
			return nil, false, nil, lastEventID, reconnectDelay, nil
		}

		if evt.ID != "" {
			lastEventID = evt.ID
		}
		if evt.Retry != "" {
			if n, perr := strconv.ParseInt(evt.Retry, 10, 64); perr == nil && n >= 0 {
				reconnectDelay = time.Duration(n) * time.Millisecond
			}
		}
		if len(evt.Data) == 0 {
			continue
		}
		if evt.Name != "" && evt.Name != "message" {
			continue
		}

		msg, err := decodeIncomingMessage(evt.Data)
		if err != nil {
			err = fmt.Errorf("%s: failed to decode event: %w", summary, err)
			s.fail(err)
			return nil, false, nil, "", 0, err
		}

		if msg.isResponse {
			if wantID == 0 {
				err = fmt.Errorf("%s: unexpected jsonrpc response on standalone stream", summary)
				s.fail(err)
				return nil, false, nil, "", 0, err
			}
			if !matchRPCID(msg.idRaw, wantID) {
				err = fmt.Errorf("%s: mismatched rpc id got %s want %d", summary, string(msg.idRaw), wantID)
				s.fail(err)
				return nil, false, nil, "", 0, err
			}
			return msg.result, true, msg.rpcErr, lastEventID, reconnectDelay, nil
		}

		if msg.method != "notifications/message" || len(msg.idRaw) > 0 {
			continue
		}
		if s.onLog == nil || s.isClosed() || ctx.Err() != nil {
			continue
		}
		logMsg, err := decodeLoggingMessage(msg.params)
		if err != nil {
			err = fmt.Errorf("%s: invalid notifications/message params: %w", summary, err)
			s.fail(err)
			return nil, false, nil, "", 0, err
		}
		// Never hold s.mu while invoking user callbacks.
		s.onLog(s.ctx, logMsg)
	}
	return nil, false, nil, lastEventID, reconnectDelay, nil
}

func (s *Session) connectSSE(ctx context.Context, lastEventID string, reconnectDelay time.Duration, initial bool) (*http.Response, error) {
	var finalErr error
	attempt := 0
	if !initial {
		attempt = 1
	}
	delay := calculateReconnectDelay(attempt)
	if reconnectDelay > 0 {
		delay = reconnectDelay
	}
	for ; attempt <= s.maxRetries; attempt++ {
		if err := waitDelay(ctx, s.done, delay); err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.url, nil)
		if err != nil {
			return nil, err
		}
		s.setMCPHeaders(req)
		if lastEventID != "" {
			req.Header.Set(lastEventIDHeader, lastEventID)
		}
		req.Header.Set("Accept", "text/event-stream")
		resp, err := s.client.Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			finalErr = err
			delay = calculateReconnectDelay(attempt + 1)
			continue
		}
		return resp, nil
	}
	if finalErr != nil {
		return nil, fmt.Errorf("connection failed after %d attempts: %w", s.maxRetries, finalErr)
	}
	return nil, fmt.Errorf("connection aborted after %d attempts", s.maxRetries)
}

func waitDelay(ctx context.Context, done <-chan struct{}, delay time.Duration) error {
	if delay <= 0 {
		select {
		case <-done:
			return ErrSessionClosed
		case <-ctx.Done():
			return ctx.Err()
		default:
			return nil
		}
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-done:
		return ErrSessionClosed
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func calculateReconnectDelay(attempt int) time.Duration {
	if attempt == 0 {
		return 0
	}
	backoff := time.Duration(float64(reconnectInitialDelay) * math.Pow(reconnectGrowFactor, float64(attempt-1)))
	backoff = min(backoff, reconnectMaxDelay)
	if backoff <= 0 {
		return 0
	}
	return backoff + rand.N(backoff)
}
