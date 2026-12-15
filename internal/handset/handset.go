// Package handset keeps all speech keys and plaintext at the agent endpoint.
package handset

import (
	"context"
	"crypto/ecdh"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"github.com/WillBeebe/comlink/internal/admission"
	"github.com/WillBeebe/comlink/internal/agreement"
	"github.com/WillBeebe/comlink/internal/delivery"
	"github.com/WillBeebe/comlink/internal/introduction"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/WillBeebe/nexum/v3/circuit"
	"github.com/WillBeebe/nexum/v3/nex"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	DefaultMaxCalls          = 1
	MaxCallsLimit            = 128
	AdmissionDomainPrefix    = admission.DomainPrefix
	IntroductionDomainPrefix = introduction.DomainPrefix
)

type Config struct {
	Local        *LocalConfig          `json:"-"`
	Introduction *introduction.Profile `json:"introduction,omitempty"`
	SubscriberID string                `json:"subscriber_id,omitempty"`
	Audience     string                `json:"audience,omitempty"`
	Identity     circuit.Identity      `json:"identity"`
	Credential   circuit.Credential    `json:"credential"`
	Roots        map[string]string     `json:"roots"`
}
type liveCall struct {
	link    *localLink
	State   circuit.State
	Private *ecdh.PrivateKey
	Key     []byte
	opMu    sync.Mutex
	chunks  *agreement.ChunkAssembler
}

// ConnectOptions configures optional handset behavior such as HTTP status
// observation, opt-in multi-call concurrency (MaxCalls in 1..128, default 1),
// proactive bearer token rotation before AccessTTL expires, and reverse-proxy
// transport authentication.
type ConnectOptions struct {
	Observe          func(int)
	MaxCalls         int
	MaxStreamRetries int
	TokenExpiresAt   time.Time
	TokenRefresh     func(context.Context) (token string, expiresAt time.Time, err error)
	TransportAuth    TransportAuth
}

// BroadcastResult captures the outcome of sending agreement envelopes on one
// answered call during Phone.BroadcastAgreements.
type BroadcastResult struct {
	Call          string             `json:"call"`
	EnvelopesSent int                `json:"envelopes_sent"`
	Delivery      *delivery.Envelope `json:"delivery,omitempty"`
	Error         string             `json:"error,omitempty"`
}

type Event struct {
	Type   string         `json:"type"`
	Call   string         `json:"call,omitempty"`
	Packet circuit.Packet `json:"packet,omitempty"`
	State  *circuit.State `json:"state,omitempty"`
	Text   string         `json:"text,omitempty"`
}
type Phone struct {
	local        *localService
	Config       Config
	remote       *mcp.ClientSession
	transport    *http.Transport
	mu           sync.Mutex
	operations   sync.Mutex
	dialMu       sync.Mutex
	maxCalls     int
	calls        map[string]*liveCall
	notify       func(Event)
	agreements   *agreement.Session
	packetSubmit func(context.Context, string, string, string) (delivery.Envelope, error)
	done         chan struct{}
	disconnect   sync.Once
}

type packetStatusKey struct{}

type authTransport struct {
	base    http.RoundTripper
	token   *atomic.Pointer[string]
	observe func(int)
}

func newTokenStore(token string) *atomic.Pointer[string] {
	store := &atomic.Pointer[string]{}
	trimmed := strings.TrimSpace(token)
	store.Store(&trimmed)
	return store
}

func (t authTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header = r.Header.Clone()
	tok := ""
	if t.token != nil {
		if ptr := t.token.Load(); ptr != nil {
			tok = *ptr
		}
	}
	r.Header.Set("Authorization", "Bearer "+tok)
	if r.Method == http.MethodDelete {
		// The SDK's graceful session Close waits for DELETE before canceling
		// its detached transport context. Bound cleanup without timing out SSE.
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		response, err := t.base.RoundTrip(r.WithContext(ctx))
		cancel()
		if response != nil && response.Body != nil {
			_ = response.Body.Close()
			response.Body = http.NoBody
		}
		return response, err
	}
	response, err := t.base.RoundTrip(r)
	status, record := 0, false
	if response != nil {
		status, record = response.StatusCode, true
	} else if r.Context().Err() == nil {
		status, record = 0, true
	}
	if record {
		if st, ok := r.Context().Value(packetStatusKey{}).(*atomic.Int32); ok {
			st.Store(int32(status))
		}
		if t.observe != nil {
			t.observe(status)
		}
	}
	return response, err
}
func newHandsetHTTPTransport(maxCalls int) *http.Transport {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	idlePerHost := maxCalls * 2
	if idlePerHost < 32 {
		idlePerHost = 32
	}
	if idlePerHost > 256 {
		idlePerHost = 256
	}
	transport.MaxIdleConnsPerHost = idlePerHost
	if transport.MaxIdleConns < idlePerHost*2 {
		transport.MaxIdleConns = idlePerHost * 2
	}
	transport.IdleConnTimeout = 90 * time.Second
	return transport
}

func Connect(ctx context.Context, cfg Config, endpoint, token, ca string, notify func(Event)) (*Phone, error) {
	return ConnectWithOptions(ctx, cfg, endpoint, token, ca, notify, ConnectOptions{})
}

// ConnectObserved optionally counts transport response codes at the endpoint.
// The observer receives only HTTP status (zero for a network error), never
// URLs, headers, credentials, or payloads. It must be nonblocking and thread safe.
func ConnectObserved(ctx context.Context, cfg Config, endpoint, token, ca string, notify func(Event), observe func(int)) (*Phone, error) {
	return ConnectWithOptions(ctx, cfg, endpoint, token, ca, notify, ConnectOptions{Observe: observe})
}

// ConnectWithOptions connects a handset with optional HTTP status observation
// and opt-in concurrent call capacity (MaxCalls in 1..128, defaulting to 1).
func ConnectWithOptions(ctx context.Context, cfg Config, endpoint, token, ca string, notify func(Event), opts ConnectOptions) (*Phone, error) {
	maxCalls := opts.MaxCalls
	if maxCalls <= 0 {
		maxCalls = DefaultMaxCalls
	}
	if maxCalls > MaxCallsLimit {
		return nil, newHandsetError(CodeInvalidRequest, false, 0, "config", "max_calls must be between 1 and 128", nil)
	}
	if e := opts.TransportAuth.Validate(); e != nil {
		return nil, e
	}
	public, e := cfg.Identity.Public()
	if e != nil || public.ID() != cfg.Credential.Owner.ID() || cfg.Credential.Admitted(cfg.Roots) != nil {
		return nil, newHandsetError(CodeInvalidConfig, false, 0, "config", "invalid endpoint identity or credential", e)
	}
	var registered atomic.Bool
	wrappedNotify := notify
	if notify != nil {
		wrappedNotify = func(ev Event) {
			if registered.Load() {
				notify(ev)
			}
		}
	}
	p := &Phone{Config: cfg, maxCalls: maxCalls, calls: map[string]*liveCall{}, notify: wrappedNotify, done: make(chan struct{})}
	if cfg.Local != nil {
		if e = p.prepareLocal(*cfg.Local); e != nil {
			return nil, e
		}
		defer func() {
			if !p.local.active.Load() {
				p.local.close()
			}
		}()
		if cfg.Local.Only {
			registered.Store(true)
			p.startLocal()
			return p, nil
		}
	}
	u, e := url.Parse(endpoint)
	if e != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "/mcp" || (u.Scheme != "https" && (u.Scheme != "http" || !net.ParseIP(u.Hostname()).IsLoopback())) {
		return nil, newHandsetError(CodeInvalidConfig, false, 0, "config", "HTTPS /mcp endpoint required (HTTP only on loopback)", e)
	}
	transport := newHandsetHTTPTransport(maxCalls)
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS13}
	if ca != "" {
		raw, e := os.ReadFile(ca)
		if e != nil {
			return nil, e
		}
		roots, e := x509.SystemCertPool()
		if e != nil {
			roots = x509.NewCertPool()
		}
		if !roots.AppendCertsFromPEM(raw) {
			return nil, newHandsetError(CodeInvalidConfig, false, 0, "config", "invalid CA", nil)
		}
		transport.TLSClientConfig.RootCAs = roots
	}
	if e := opts.TransportAuth.applyTLS(transport.TLSClientConfig); e != nil {
		return nil, e
	}
	baseRT, e := opts.TransportAuth.wrapRoundTripper(transport)
	if e != nil {
		return nil, e
	}
	p.transport = transport
	tokenStore := newTokenStore(token)
	var lastStatus atomic.Int32
	observe := func(st int) {
		lastStatus.Store(int32(st))
		if opts.Observe != nil {
			opts.Observe(st)
		}
	}
	httpClient := &http.Client{Transport: authTransport{base: baseRT, token: tokenStore, observe: observe}, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirect refused") }}
	client := mcp.NewClient(&mcp.Implementation{Name: "comlink-handset", Version: "0.1.0"}, &mcp.ClientOptions{
		KeepAlive: 10 * time.Second,
		Logger:    slog.New(slog.NewTextHandler(io.Discard, nil)),
		LoggingMessageHandler: func(ctx context.Context, r *mcp.LoggingMessageRequest) {
			if r.Params.Logger != "comlink.events" {
				return
			}
			raw, _ := json.Marshal(r.Params.Data)
			var event Event
			if json.Unmarshal(raw, &event) == nil {
				p.receive(event)
			}
		},
	})
	lastStatus.Store(0)
	p.remote, e = client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: endpoint, HTTPClient: httpClient, MaxRetries: opts.MaxStreamRetries}, nil)
	if e != nil {
		st := int(lastStatus.Load())
		transport.CloseIdleConnections()
		return nil, classifyHTTPOrNet(st, e, "connect", "")
	}
	lastStatus.Store(0)
	if e = p.remote.SetLoggingLevel(ctx, &mcp.SetLoggingLevelParams{Level: "info"}); e != nil {
		st := int(lastStatus.Load())
		p.Close()
		return nil, classifyHTTPOrNet(st, e, "connect", "")
	}
	args := map[string]any{"credential": cfg.Credential, "proof": circuit.RegistrationProof(cfg.Identity, p.remote.ID())}
	if maxCalls > 1 {
		args["max_calls"] = maxCalls
	}
	if cfg.Introduction != nil {
		signed, err := introduction.Sign(cfg.Identity, cfg.Credential.Number, p.remote.ID(), *cfg.Introduction)
		if err != nil {
			p.Close()
			return nil, newHandsetError(CodeInvalidRequest, false, 0, "register", "", err)
		}
		args["introduction"] = signed
	}
	lastStatus.Store(0)
	if _, e = p.rpc(ctx, "register", args); e != nil {
		st := int(lastStatus.Load())
		p.Close()
		return nil, classifyRegisterRPCError(st, e)
	}
	registered.Store(true)
	if p.local != nil {
		p.startLocal()
	}
	go func() {
		_ = p.remote.Wait()
		p.disconnected()
		_ = p.remote.Close()
		if p.transport != nil {
			p.transport.CloseIdleConnections()
		}
	}()
	if opts.TokenRefresh != nil {
		go p.runTokenRefresh(tokenStore, opts.TokenExpiresAt, opts.TokenRefresh)
	}
	return p, nil
}

func refreshWait(expiresAt time.Time) time.Duration {
	if expiresAt.IsZero() {
		return admission.AccessTTL * 7 / 10
	}
	rem := time.Until(expiresAt)
	if rem <= 0 {
		return 20 * time.Millisecond
	}
	wait := rem * 7 / 10
	if wait < 20*time.Millisecond {
		wait = 20 * time.Millisecond
	}
	return wait
}

func (p *Phone) runTokenRefresh(tokenStore *atomic.Pointer[string], expiresAt time.Time, refresh func(context.Context) (string, time.Time, error)) {
	wait := refreshWait(expiresAt)
	retry := 2 * time.Second
	timer := time.NewTimer(wait)
	defer timer.Stop()
	for {
		select {
		case <-p.done:
			return
		case <-timer.C:
		}
		timeout := 15 * time.Second
		if !expiresAt.IsZero() {
			if rem := time.Until(expiresAt); rem > 0 && rem < timeout {
				timeout = rem
			}
		}
		if timeout < 100*time.Millisecond {
			timeout = 100 * time.Millisecond
		}
		reqCtx, cancel := context.WithTimeout(context.Background(), timeout)
		stopWatch := make(chan struct{})
		go func() {
			select {
			case <-p.done:
				cancel()
			case <-stopWatch:
			}
		}()
		nextToken, nextExp, err := refresh(reqCtx)
		nextToken = strings.TrimSpace(nextToken)
		if err == nil && nextToken != "" {
			tokenStore.Store(&nextToken)
			// Proactively ping so the exchange advances s.principal.ExpiresAt
			// immediately even on idle circuits.
			if p.remote != nil {
				_ = p.remote.Ping(reqCtx, nil)
			}
		}
		close(stopWatch)
		cancel()
		if err == nil && nextToken != "" {
			expiresAt = nextExp
			retry = 2 * time.Second
			timer.Reset(refreshWait(expiresAt))
			continue
		}
		delay := retry
		if !expiresAt.IsZero() {
			if rem := time.Until(expiresAt); rem > 0 && rem/3 < delay {
				delay = rem / 3
			}
		}
		if delay < 20*time.Millisecond {
			delay = 20 * time.Millisecond
		}
		if retry < 15*time.Second {
			retry *= 2
			if retry > 15*time.Second {
				retry = 15 * time.Second
			}
		}
		timer.Reset(delay)
	}
}

func (p *Phone) effectiveMaxCalls() int {
	if p.maxCalls <= 0 {
		return 1
	}
	return p.maxCalls
}

// Connected reports whether the authenticated remote session remains usable.
// Registration must establish a new session after remote loss.
func (p *Phone) AttachAgreements(s *agreement.Session) {
	p.mu.Lock()
	p.agreements = s
	p.mu.Unlock()
}

func (p *Phone) Agreements() *agreement.Session {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.agreements
}

func (p *Phone) Connected() bool {
	select {
	case <-p.done:
		return false
	default:
		return true
	}
}

func (p *Phone) disconnected() {
	ids, first := p.markDisconnected()
	if first && p.transport != nil {
		p.transport.CloseIdleConnections()
	}
	p.notifyDisconnected(ids, first)
}

func (p *Phone) markDisconnected() (ids []string, first bool) {
	p.disconnect.Do(func() {
		close(p.done)
		if p.local != nil {
			p.local.close()
		}
		ids = p.dropCalls()
		first = true
	})
	return ids, first
}

func (p *Phone) notifyDisconnected(ids []string, first bool) {
	// The once guard protects state changes, never user callbacks. A runtime
	// reacting to closure may itself request another Close.
	if first && p.notify != nil {
		for _, id := range ids {
			p.notify(Event{Type: "closed", Call: id})
		}
		p.notify(Event{Type: "disconnected"})
	}
}

// A failed packet submission may already have changed the remote circuit.
// Retire the session instead of forgetting the only state that could close it.
// State changes precede unlocking; callbacks run after all operation locks.
func (p *Phone) finishOperation(failedSubmission bool) {
	if !failedSubmission {
		p.operations.Unlock()
		return
	}
	ids, first := p.markDisconnected()
	p.operations.Unlock()
	if p.remote != nil {
		// Close waits for notification handlers. Keep it off a handler's stack;
		// authTransport bounds the remote DELETE even if the gateway stalls.
		go func() { _ = p.remote.Close() }()
	}
	p.notifyDisconnected(ids, first)
}

func (p *Phone) Close() {
	p.disconnected()
	if p.remote != nil {
		_ = p.remote.Close()
	}
	if p.transport != nil {
		p.transport.CloseIdleConnections()
	}
}
func (p *Phone) finishCallOperation(lock *sync.Mutex, failedSubmission bool) {
	if !failedSubmission {
		lock.Unlock()
		return
	}
	ids, first := p.markDisconnected()
	lock.Unlock()
	if p.remote != nil {
		go func() { _ = p.remote.Close() }()
	}
	p.notifyDisconnected(ids, first)
}

func (p *Phone) dropCalls() []string {
	p.mu.Lock()
	ids := make([]string, 0, len(p.calls))
	for id, c := range p.calls {
		if c.link != nil {
			c.link.Close()
		}
		clear(c.Key)
		c.Private = nil
		if c.chunks != nil {
			c.chunks.Clear()
			c.chunks = nil
		}
		ids = append(ids, id)
		delete(p.calls, id)
	}
	p.mu.Unlock()
	return ids
}

func (p *Phone) rpc(ctx context.Context, name string, args any) (json.RawMessage, error) {
	raw, err := p.rpcResult(ctx, name, args)
	if err != nil {
		return raw, err
	}
	if raw == nil {
		return nil, errors.New("missing result")
	}
	return raw, nil
}

func (p *Phone) rpcResult(ctx context.Context, name string, args any) (json.RawMessage, error) {
	if !p.Connected() {
		return nil, errors.New("exchange disconnected; register a fresh session")
	}
	r, e := p.remote.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
	if e != nil {
		return nil, e
	}
	raw := toolPayload(r)
	if r.IsError {
		for _, content := range r.Content {
			if t, ok := content.(*mcp.TextContent); ok && t.Text != "" {
				return raw, errors.New(t.Text)
			}
		}
		return raw, errors.New("exchange rejected operation")
	}
	if len(raw) == 0 {
		return nil, errors.New("missing result")
	}
	return raw, nil
}

func toolPayload(r *mcp.CallToolResult) json.RawMessage {
	if r == nil {
		return nil
	}
	if r.StructuredContent != nil {
		raw, err := json.Marshal(r.StructuredContent)
		if err == nil {
			return raw
		}
	}
	for _, content := range r.Content {
		if t, ok := content.(*mcp.TextContent); ok && json.Valid([]byte(t.Text)) {
			return []byte(t.Text)
		}
	}
	return nil
}

func (p *Phone) rpcPacket(ctx context.Context, name string, packet circuit.Packet) (delivery.Envelope, error) {
	expect := delivery.Bind(packet.Call, packet.Seq)
	var status atomic.Int32
	callCtx := context.WithValue(ctx, packetStatusKey{}, &status)
	raw, err := p.rpcResult(callCtx, name, map[string]any{"packet": packet})
	env := delivery.Classify(raw, err, expect, int(status.Load()))
	if env.Outcome == delivery.SwitchAccepted {
		return env, nil
	}
	if err == nil {
		err = errors.New(env.Reason)
	}
	return env, delivery.Wrap(env, err)
}
func (p *Phone) UpdateIntroduction(ctx context.Context, profile introduction.Profile) error {
	if !profile.Valid() {
		return circuit.ErrInvalid
	}
	if p.remote == nil && p.local != nil {
		p.local.profile.Store(&profile)
		return nil
	}
	signed, err := introduction.Sign(p.Config.Identity, p.Config.Credential.Number, p.remote.ID(), profile)
	if err != nil {
		return err
	}
	_, err = p.rpc(ctx, "update_profile", map[string]any{"introduction": signed})
	if err == nil && p.local != nil {
		p.local.profile.Store(&profile)
	}
	return err
}

func (p *Phone) Whois(ctx context.Context, number string) (map[string]any, error) {
	if p.routeLocal(number) {
		link, err := p.openLocal(ctx, number)
		if err != nil {
			return nil, err
		}
		defer link.Close()
		return map[string]any{"online": true, "credential": link.peer, "introduction": link.profile, "introduction_self_described": true}, nil
	}
	raw, e := p.rpc(ctx, "whois", map[string]string{"number": number})
	if e != nil {
		return nil, e
	}
	var result struct {
		Online       bool                 `json:"online"`
		Introduction *introduction.Signed `json:"introduction,omitempty"`
		Credential   circuit.Credential   `json:"credential"`
	}
	if json.Unmarshal(raw, &result) != nil {
		return nil, circuit.ErrInvalid
	}
	if result.Online && (result.Credential.Number != number || result.Credential.Admitted(p.Config.Roots) != nil) {
		return nil, circuit.ErrInvalid
	}
	out := map[string]any{"online": result.Online, "credential": result.Credential}
	if result.Online && result.Introduction != nil {
		if !result.Introduction.Verify(result.Credential) {
			return nil, circuit.ErrInvalid
		}
		out["introduction"] = result.Introduction.Profile
		out["introduction_self_described"] = true
	}
	return out, nil
}

// reserveDial rechecks the handset after peer lookup and key generation.
// A late dial must never repopulate a disconnected phone or replace a live call.
func (p *Phone) reserveDial(id string, c *liveCall) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.Connected() {
		return errors.New("handset disconnected")
	}
	if p.calls[id] != nil {
		return errors.New("duplicate call ID")
	}
	if len(p.calls) >= p.effectiveMaxCalls() {
		return errors.New("busy")
	}
	p.calls[id] = c
	return nil
}

func (p *Phone) Dial(ctx context.Context, to string) (string, error) {
	env, err := p.DialSubmission(ctx, to)
	return env.Call, err
}

func (p *Phone) DialSubmission(ctx context.Context, to string) (delivery.Envelope, error) {
	p.dialMu.Lock()
	failedSubmission := false
	defer func() { p.finishCallOperation(&p.dialMu, failedSubmission) }()
	if p.routeLocal(to) {
		return p.dialLocal(ctx, to)
	}
	found, e := p.Whois(ctx, to)
	if e != nil {
		return delivery.Local(delivery.NotSubmitted, "", 0, e), delivery.Wrap(delivery.Local(delivery.NotSubmitted, "", 0, e), e)
	}
	if found["online"] != true {
		e = errors.New("offline: no voicemail")
		return delivery.Local(delivery.NotSubmitted, "", 0, e), delivery.Wrap(delivery.Local(delivery.NotSubmitted, "", 0, e), e)
	}
	peer := found["credential"].(circuit.Credential)
	private, e := circuit.Ephemeral()
	if e != nil {
		return delivery.Local(delivery.NotSubmitted, "", 0, e), delivery.Wrap(delivery.Local(delivery.NotSubmitted, "", 0, e), e)
	}
	packet := circuit.Packet{Kind: "comlink.circuit", Call: circuit.RandomID(), Epoch: circuit.SessionEpoch(p.remote.ID()), From: p.Config.Credential.Number, To: to, Type: "dial", Seq: 1, Key: private.PublicKey().Bytes()}
	packet.Sign(p.Config.Identity)
	state, e := circuit.Open(p.Config.Credential, peer, packet)
	if e != nil {
		return delivery.Local(delivery.NotSubmitted, packet.Call, packet.Seq, e), delivery.Wrap(delivery.Local(delivery.NotSubmitted, packet.Call, packet.Seq, e), e)
	}
	if e = p.reserveDial(packet.Call, &liveCall{State: state, Private: private}); e != nil {
		env := delivery.Local(delivery.NotSubmitted, packet.Call, packet.Seq, e)
		return env, delivery.Wrap(env, e)
	}
	env, e := p.rpcPacket(ctx, "dial", packet)
	if e != nil {
		failedSubmission = true
		return env, e
	}
	return env, nil
}

func (p *Phone) Act(ctx context.Context, id, action, text string) error {
	_, err := p.ActSubmission(ctx, id, action, text)
	return err
}

func (p *Phone) ActSubmission(ctx context.Context, id, action, text string) (delivery.Envelope, error) {
	p.mu.Lock()
	c := p.calls[id]
	p.mu.Unlock()
	return p.actOnCall(ctx, id, action, text, c)
}

func (p *Phone) actOnCall(ctx context.Context, id, action, text string, c *liveCall) (delivery.Envelope, error) {
	if c == nil {
		e := errors.New("closed or unknown circuit")
		env := delivery.Local(delivery.NotSubmitted, id, 0, e)
		return env, delivery.Wrap(env, e)
	}
	// Keep the original call pinned. A new call with the same ID has its own
	// lock and must never inherit an operation intended for its predecessor.
	held := &c.opMu
	held.Lock()
	failedSubmission := false
	defer func() { p.finishCallOperation(held, failedSubmission) }()
	p.mu.Lock()
	if p.calls[id] != c {
		p.mu.Unlock()
		e := errors.New("closed or unknown circuit")
		env := delivery.Local(delivery.NotSubmitted, id, 0, e)
		return env, delivery.Wrap(env, e)
	}
	other := c.State.Callee
	if other.Number == p.Config.Credential.Number {
		other = c.State.Caller
	}
	packet := circuit.Packet{Kind: "comlink.circuit", Call: id, Epoch: c.State.Dial.Epoch, From: p.Config.Credential.Number, To: other.Number, Type: action, Seq: c.State.Sequences[p.Config.Credential.Number] + 1, Previous: c.State.Head}
	var e error
	switch action {
	case "answer":
		c.Private, e = circuit.Ephemeral()
		if e == nil {
			packet.Key = c.Private.PublicKey().Bytes()
			packet.Sign(p.Config.Identity)
		}
	case "say", "agree":
		if c.State.Phase != "accepted" {
			p.mu.Unlock()
			e = errors.New("recipient has not answered")
			return delivery.Local(delivery.NotSubmitted, id, packet.Seq, e), delivery.Wrap(delivery.Local(delivery.NotSubmitted, id, packet.Seq, e), e)
		}
		e = circuit.Seal(c.Key, []byte(text), &packet, p.Config.Identity)
	case "reject", "hangup":
		packet.Sign(p.Config.Identity)
	default:
		e = circuit.ErrInvalid
	}
	if e == nil {
		var state circuit.State
		state, e = circuit.Apply(c.State, packet)
		if e == nil {
			if action == "answer" {
				var key []byte
				key, e = circuit.Key(c.Private, state.Dial.Key, state)
				if e == nil {
					c.State = state
					c.Key = key
					c.Private = nil
				}
			} else {
				c.State = state
			}
		}
	}
	p.mu.Unlock()
	if e != nil {
		return delivery.Local(delivery.NotSubmitted, id, packet.Seq, e), delivery.Wrap(delivery.Local(delivery.NotSubmitted, id, packet.Seq, e), e)
	}
	if c.link != nil {
		env, err := c.link.submit(ctx, packet)
		if err != nil || action == "hangup" || action == "reject" {
			c.link.Close()
		}
		return env, err
	}
	env, e := p.rpcPacket(ctx, action, packet)
	if e != nil {
		failedSubmission = true
		return env, e
	}
	if action == "hangup" || action == "reject" {
		p.forget(id, c)
	}
	return env, nil
}
func (p *Phone) acceptedPeer(call string) (nex.Public, string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	c := p.calls[call]
	if c == nil || c.State.Phase != "accepted" || len(c.Key) == 0 {
		return nex.Public{}, "", errors.New("answered call required")
	}
	if c.State.Caller.Number == p.Config.Credential.Number {
		return c.State.Callee.Owner, c.State.Callee.Number, nil
	}
	if c.State.Callee.Number == p.Config.Credential.Number {
		return c.State.Caller.Owner, c.State.Caller.Number, nil
	}
	return nex.Public{}, "", errors.New("answered call required")
}

func (p *Phone) submit(ctx context.Context, call, action, text string) (delivery.Envelope, error) {
	if p.packetSubmit != nil {
		return p.packetSubmit(ctx, call, action, text)
	}
	return p.ActSubmission(ctx, call, action, text)
}

// SendAgreementBytes sends a signed agreement envelope over an answered call,
// transparently splitting envelopes > 60 KiB (up to 2 MiB) into content-addressed
// comlink-agree-chunk-v1 frames while keeping <= 60 KiB envelopes single-packet.
func (p *Phone) SendAgreementBytes(ctx context.Context, call string, raw []byte) (delivery.Envelope, error) {
	frames, err := agreement.SplitForWire(raw)
	if err != nil {
		env := delivery.Local(delivery.NotSubmitted, call, 0, err)
		return env, delivery.Wrap(env, err)
	}
	var last delivery.Envelope
	for _, frame := range frames {
		env, sendErr := p.submit(ctx, call, "agree", string(frame))
		last = env
		if sendErr != nil {
			return env, sendErr
		}
	}
	return last, nil
}

// BroadcastAgreements sends per-call agreement envelopes across multiple
// answered calls in parallel using a bounded worker pool. Each call keeps its
// own independent E2EE circuit key and per-call sequencing lock.
func (p *Phone) BroadcastAgreements(ctx context.Context, targets map[string][][]byte, maxConcurrency int) map[string]BroadcastResult {
	results := make(map[string]BroadcastResult, len(targets))
	if len(targets) == 0 {
		return results
	}
	if maxConcurrency <= 0 {
		maxConcurrency = 8
	}
	if maxConcurrency > MaxCallsLimit {
		maxConcurrency = MaxCallsLimit
	}
	sem := make(chan struct{}, maxConcurrency)
	var mu sync.Mutex
	var wg sync.WaitGroup
	for callID, envs := range targets {
		wg.Add(1)
		go func(cid string, list [][]byte) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				mu.Lock()
				results[cid] = BroadcastResult{Call: cid, Error: ctx.Err().Error()}
				mu.Unlock()
				return
			}
			res := BroadcastResult{Call: cid}
			for _, raw := range list {
				env, err := p.SendAgreementBytes(ctx, cid, raw)
				envCopy := env
				res.Delivery = &envCopy
				if err != nil {
					res.Error = err.Error()
					break
				}
				res.EnvelopesSent++
			}
			mu.Lock()
			results[cid] = res
			mu.Unlock()
		}(callID, envs)
	}
	wg.Wait()
	return results
}

func (p *Phone) forget(id string, expected *liveCall) {
	p.mu.Lock()
	if c := p.calls[id]; c != nil && c == expected {
		clear(c.Key)
		c.Private = nil
		if c.chunks != nil {
			c.chunks.Clear()
			c.chunks = nil
		}
		delete(p.calls, id)
	}
	p.mu.Unlock()
}
func (p *Phone) receive(event Event) { p.receiveFrom(event, nil) }
func (p *Phone) receiveFrom(event Event, link *localLink) {
	// The relay supplies event metadata, never trusted prose. Only a successful
	// authenticated speech decryption below may populate local event text.
	event.Text = ""
	p.mu.Lock()
	if !p.Connected() {
		p.mu.Unlock()
		return
	}
	key := event.Packet.Call
	if event.Type == "closed" {
		key = event.Call
	}
	current := p.calls[key]
	if (current != nil && current.link != link) || (current == nil && link != nil && event.Type != "ring") || (current != nil && event.Type == "ring") {
		p.mu.Unlock()
		return
	}
	var e error
	if event.Type == "closed" {
		if c := p.calls[event.Call]; c != nil {
			clear(c.Key)
			c.Private = nil
			if c.chunks != nil {
				c.chunks.Clear()
				c.chunks = nil
			}
			delete(p.calls, event.Call)
		}
		p.mu.Unlock()
		if p.notify != nil {
			p.notify(Event{Type: "closed", Call: event.Call})
		}
		return
	}
	packet := event.Packet
	event.Call = packet.Call
	var agreementPlain []byte
	var agreementSender nex.Public
	var agreements *agreement.Session
	validType := event.Type == "ring" && packet.Type == "dial"
	switch event.Type {
	case "answer", "reject", "say", "agree", "hangup":
		validType = event.Type == packet.Type
	}
	if !validType {
		e = circuit.ErrInvalid
	} else if event.Type == "ring" {
		if event.State == nil || event.State.Caller.Admitted(p.Config.Roots) != nil || event.State.Callee.Owner.ID() != p.Config.Credential.Owner.ID() || event.State.Callee.Number != p.Config.Credential.Number || len(p.calls) >= p.effectiveMaxCalls() {
			e = circuit.ErrInvalid
		} else {
			var state circuit.State
			state, e = circuit.Open(event.State.Caller, event.State.Callee, packet)
			if e == nil {
				p.calls[packet.Call] = &liveCall{State: state, link: link}
			}
		}
	} else {
		c := p.calls[packet.Call]
		if c == nil {
			e = circuit.ErrInvalid
		} else {
			var next circuit.State
			next, e = circuit.Apply(c.State, packet)
			if e == nil {
				c.State = next
				switch packet.Type {
				case "answer":
					if c.Private == nil {
						e = circuit.ErrInvalid
					} else {
						c.Key, e = circuit.Key(c.Private, packet.Key, c.State)
						c.Private = nil
					}
				case "say", "agree":
					owner := c.State.Caller.Owner
					if packet.From == c.State.Callee.Number {
						owner = c.State.Callee.Owner
					}
					var text []byte
					text, e = circuit.Unseal(c.Key, packet, owner)
					if e != nil {
						break
					}
					if packet.Type == "agree" || agreement.IsEnvelope(text) {
						event.Text = ""
						if packet.Type == "agree" && agreement.IsChunk(text) {
							if c.chunks == nil {
								c.chunks = agreement.NewChunkAssembler()
							}
							reassembled, done, cerr := c.chunks.Feed(text)
							if cerr == nil && done && agreement.IsEnvelope(reassembled) {
								agreementPlain = reassembled
								agreementSender = owner
								agreements = p.agreements
							}
						} else if agreement.IsEnvelope(text) {
							agreementPlain = append([]byte(nil), text...)
							agreementSender = owner
							agreements = p.agreements
						}
						clear(text)
					} else if packet.Type == "say" {
						event.Text = string(text)
					}
				case "reject", "hangup":
					clear(c.Key)
					c.Private = nil
					if c.chunks != nil {
						c.chunks.Clear()
						c.chunks = nil
					}
					delete(p.calls, packet.Call)
				}
			}
		}
	}
	closed := false
	if e != nil {
		if c := p.calls[packet.Call]; c != nil {
			clear(c.Key)
			c.Private = nil
			if c.chunks != nil {
				c.chunks.Clear()
				c.chunks = nil
			}
			delete(p.calls, packet.Call)
			closed = true
		}
	}
	p.mu.Unlock()
	if link != nil {
		if e != nil {
			link.Close()
		} else if link.ack(packet) != nil {
			link.Close()
		}
	}
	skipNotify := packet.Type == "agree" && agreementPlain == nil
	if e == nil && agreementPlain != nil {
		if agreements == nil {
			skipNotify = true
		} else if _, isAck, incErr := agreements.IncomingWithAck(agreementPlain, agreementSender); incErr != nil {
			skipNotify = true
		} else if isAck {
			event.Type = "agreement"
			event.Text = ""
		} else {
			event.Type = "agreement"
			event.Text = ""
		}
		clear(agreementPlain)
	}
	if closed && p.notify != nil {
		p.notify(Event{Type: "closed", Call: packet.Call})
	}
	if closed && link == nil && p.remote != nil {
		// Close waits for notification handlers, so it cannot run on this
		// handler's stack. Dropping the session also ends the peer's circuit.
		go p.Close()
	}
	if e == nil && !skipNotify && p.notify != nil {
		event.State = nil
		event.Packet.Body = nil
		p.notify(event)
		if link != nil && (packet.Type == "hangup" || packet.Type == "reject") {
			p.notify(Event{Type: "closed", Call: packet.Call})
		}
	}
}
