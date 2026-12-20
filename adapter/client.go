package adapter

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"sync"
	"time"
	"unicode"

	"github.com/WillBeebe/comlink/adapter/outcomepolicy"
)

const (
	EventsCapability   = "comlink.fyi/events"
	EventsVersion      = 1
	OutcomesCapability = "comlink.fyi/outcomes"
	OutcomesVersion    = 1
	MaxCalls           = 128

	maxStdioLineBytes = 262144
	maxPendingRPCs    = 32
	maxAbandonedRPCs  = 64
	maxEventTextBytes = 65536
)

var (
	// HandsetTools are the core Comlink handset tools exposed to callbacks.
	HandsetTools = map[string]bool{
		"register": true, "whois": true, "dial": true,
		"answer": true, "reject": true, "say": true, "hangup": true,
	}
	// ProfileTools are profile management handset tools.
	ProfileTools = map[string]bool{"update_profile": true}
	// ContactTools are optional owner-managed address-book tools (never exposed to callbacks).
	ContactTools = map[string]bool{
		"my_number": true, "contacts_list": true, "contacts_save": true, "contacts_remove": true,
	}

	callIDRe = regexp.MustCompile(`^[0-9a-f]{64}$`)
	numberRe = regexp.MustCompile(`^[0-9a-z]{128}$`)
)

// ComlinkError is a payload-free local transport or MCP failure.
type ComlinkError struct {
	Msg string
}

func (e *ComlinkError) Error() string { return e.Msg }

// DeliveryEnvelope is a structured outcome returned by a handset tool call.
type DeliveryEnvelope struct {
	Outcome string `json:"outcome"`
	Call    string `json:"call,omitempty"`
	Seq     int    `json:"seq,omitempty"`
	Reason  string `json:"reason,omitempty"`
}

// DeliveryError represents an outcome-classified Comlink tool refusal or unknown delivery.
type DeliveryError struct {
	Delivery DeliveryEnvelope
	Outcome  string
}

func (e *DeliveryError) Error() string {
	return fmt.Sprintf("Comlink tool refused (%s)", e.Outcome)
}

func (e *DeliveryError) Unwrap() error {
	return &ComlinkError{Msg: e.Error()}
}

// Event is a live handset event emitted over the MCP event stream.
type Event struct {
	Type   string `json:"type"`
	Call   string `json:"call"`
	Sender string `json:"sender"`
	Text   string `json:"text"`
}

func mapOutcome(outcome string) outcomepolicy.DeliveryOutcome {
	switch outcome {
	case "not_submitted":
		return outcomepolicy.DeliveryOutcomeNotSubmitted
	case "refused":
		return outcomepolicy.DeliveryOutcomeRefused
	case "switch_accepted":
		return outcomepolicy.DeliveryOutcomeSwitchAccepted
	case "unknown":
		return outcomepolicy.DeliveryOutcomeUnknownOutcome
	case "call_closed":
		return outcomepolicy.DeliveryOutcomeCallClosed
	default:
		return outcomepolicy.DeliveryOutcomeInvalidOutcome
	}
}

func mapActionKind(action string) outcomepolicy.ActionKind {
	switch action {
	case "dial":
		return outcomepolicy.ActionKindActDial
	case "answer":
		return outcomepolicy.ActionKindActAnswer
	case "reject":
		return outcomepolicy.ActionKindActReject
	case "say":
		return outcomepolicy.ActionKindActSay
	case "hangup":
		return outcomepolicy.ActionKindActHangup
	default:
		return outcomepolicy.ActionKindActOther
	}
}

func mapEventKind(kind string) outcomepolicy.EventKind {
	switch kind {
	case "ring":
		return outcomepolicy.EventKindEvRing
	case "answer":
		return outcomepolicy.EventKindEvAnswer
	case "say":
		return outcomepolicy.EventKindEvSay
	case "agreement":
		return outcomepolicy.EventKindEvAgreement
	case "reject":
		return outcomepolicy.EventKindEvReject
	case "hangup":
		return outcomepolicy.EventKindEvHangup
	case "closed":
		return outcomepolicy.EventKindEvClosed
	case "disconnected":
		return outcomepolicy.EventKindEvDisconnected
	default:
		return outcomepolicy.EventKindEvUnknown
	}
}

// IsTerminalEvent reports whether kind terminates a call or session (via Fari outcomepolicy).
func IsTerminalEvent(kind string) bool {
	ok, err := outcomepolicy.IsTerminalEvent(mapEventKind(kind))
	return err == nil && ok
}

// ValidateToolList checks that a handset's tools/list contains no duplicate
// names and includes all required core Comlink handset tools.
func ValidateToolList(listed map[string]any) error {
	rawTools, ok := listed["tools"].([]any)
	if !ok {
		return &ComlinkError{Msg: "unexpected handset tools"}
	}
	seen := make(map[string]bool, len(rawTools))
	for _, item := range rawTools {
		m, ok := item.(map[string]any)
		if !ok {
			return &ComlinkError{Msg: "unexpected handset tools"}
		}
		name, ok := m["name"].(string)
		if !ok || seen[name] {
			return &ComlinkError{Msg: "unexpected handset tools"}
		}
		seen[name] = true
	}
	for req := range HandsetTools {
		if !seen[req] {
			return &ComlinkError{Msg: "unexpected handset tools"}
		}
	}
	return nil
}

// ParseDeliveryEnvelope parses an optional delivery outcome envelope.
// Returns (nil, nil) if value has no "outcome" field.
func ParseDeliveryEnvelope(value map[string]any) (*DeliveryEnvelope, error) {
	if value == nil {
		return nil, nil
	}
	rawOutcome, exists := value["outcome"]
	if !exists {
		return nil, nil
	}
	outcome, ok := rawOutcome.(string)
	if !ok || mapOutcome(outcome) == outcomepolicy.DeliveryOutcomeInvalidOutcome {
		return nil, &ComlinkError{Msg: "invalid delivery outcome"}
	}
	call := ""
	if rawCall, ok := value["call"]; ok && rawCall != nil {
		s, ok := rawCall.(string)
		if !ok {
			return nil, &ComlinkError{Msg: "invalid delivery envelope"}
		}
		call = s
	}
	seq := 0
	if rawSeq, ok := value["seq"]; ok && rawSeq != nil {
		n, ok := jsonExactInt(rawSeq)
		if !ok || n < 0 {
			return nil, &ComlinkError{Msg: "invalid delivery envelope"}
		}
		seq = n
	}
	reason := ""
	if rawReason, ok := value["reason"]; ok && rawReason != nil {
		s, ok := rawReason.(string)
		if !ok {
			return nil, &ComlinkError{Msg: "invalid delivery envelope"}
		}
		reason = s
	}
	return &DeliveryEnvelope{Outcome: outcome, Call: call, Seq: seq, Reason: reason}, nil
}

func jsonExactInt(v any) (int, bool) {
	switch x := v.(type) {
	case int:
		return x, true
	case int64:
		return int(x), true
	case float64:
		if math.Trunc(x) == x && !math.IsInf(x, 0) && !math.IsNaN(x) {
			return int(x), true
		}
		return 0, false
	case json.Number:
		i, err := x.Int64()
		if err != nil {
			return 0, false
		}
		return int(i), true
	default:
		return 0, false
	}
}

// IsDeliveryAccepted evaluates structured outcome envelopes or legacy handset
// tool responses via the Fari-compiled outcomepolicy.
func IsDeliveryAccepted(value map[string]any, action, expectedCall string) bool {
	if value == nil {
		return false
	}
	if _, hasOutcome := value["outcome"]; hasOutcome {
		env, err := ParseDeliveryEnvelope(value)
		if err != nil || env == nil {
			return false
		}
		callMatches := expectedCall == "" || env.Call == "" || env.Call == expectedCall
		ok, perr := outcomepolicy.IsOutcomeAccepted(mapOutcome(env.Outcome), callMatches)
		return perr == nil && ok
	}
	sentBool, _ := value["sent"].(bool)
	okBool, _ := value["ok"].(bool)
	_, hasCallStr := value["call"].(string)
	ok, err := outcomepolicy.IsLegacyAccepted(mapActionKind(action), sentBool, okBool, hasCallStr)
	return err == nil && ok
}

// ValidateProfileField checks rune length and rejects Unicode Cc/Cf control chars.
func ValidateProfileField(label, value string, limit int) error {
	if len([]rune(value)) > limit {
		return fmt.Errorf("%s must be at most %d characters", label, limit)
	}
	for _, r := range value {
		if unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Cf, r) {
			return fmt.Errorf("%s contains disallowed control characters", label)
		}
	}
	return nil
}

// BackoffPolicy defines bounded exponential backoff settings for session reconnection.
type BackoffPolicy struct {
	InitialDelay float64
	MaxDelay     float64
	Multiplier   float64
	Jitter       float64
	MaxAttempts  *int
}

// DefaultBackoffPolicy returns the standard Comlink reconnect backoff policy.
func DefaultBackoffPolicy() BackoffPolicy {
	return BackoffPolicy{
		InitialDelay: 1.0,
		MaxDelay:     30.0,
		Multiplier:   2.0,
		Jitter:       0.0,
	}
}

// Validate checks backoff bounds.
func (p BackoffPolicy) Validate() error {
	if p.InitialDelay <= 0 || p.MaxDelay < p.InitialDelay {
		return errors.New("invalid backoff delay bounds")
	}
	if p.Multiplier < 1.0 {
		return errors.New("multiplier must be >= 1.0")
	}
	if p.Jitter < 0.0 || p.Jitter >= 1.0 {
		return errors.New("jitter must be in [0.0, 1.0)")
	}
	if p.MaxAttempts != nil && *p.MaxAttempts < 1 {
		return errors.New("max_attempts must be a positive integer or nil")
	}
	return nil
}

// DelayFor returns the bounded delay in seconds for the 1-based attempt number.
func (p BackoffPolicy) DelayFor(attempt int, randFn func() float64) float64 {
	if attempt < 1 {
		attempt = 1
	}
	delay := math.Min(p.MaxDelay, p.InitialDelay*math.Pow(p.Multiplier, float64(attempt-1)))
	if p.Jitter > 0 {
		if randFn == nil {
			randFn = rand.Float64
		}
		factor := 1.0 + (randFn()*2.0-1.0)*p.Jitter
		delay = math.Max(0.0, math.Min(p.MaxDelay, delay*factor))
	}
	return delay
}

// HandsetLink is the minimal interface implemented by *Comlink and test fakes.
type HandsetLink interface {
	Open(ctx context.Context) error
	Register(ctx context.Context) (string, error)
	Number() string
	Tool(ctx context.Context, name string, args map[string]any) (map[string]any, error)
	Request(ctx context.Context, method string, params map[string]any) (map[string]any, error)
	Events() <-chan Event
	SetOnTerminal(fn func(Event)) bool
	ClearOnTerminal()
	Stop()
	Close() error
}

// ComlinkOptions configures a Comlink handset subprocess adapter.
type ComlinkOptions struct {
	Binary          string
	State           string
	Endpoint        string
	Roots           string
	CA              string
	Timeout         time.Duration
	MaxCalls        int
	Name            *string
	Bio             *string
	RequireOutcomes bool
}

// Comlink manages one handset subprocess and independent reader goroutine.
// It never automatically reconnects; wrap with ReconnectingComlink for reconnects.
type Comlink struct {
	opts               ComlinkOptions
	supportsOutcomes   bool
	negotiatedMaxCalls int

	mu            sync.Mutex
	cmd           *exec.Cmd
	stdin         io.WriteCloser
	stdout        io.ReadCloser
	writeMu       sync.Mutex
	pending       map[int]chan rpcResponse
	abandoned     map[int]bool
	sequence      int
	eventSequence int
	events        chan Event
	closed        bool
	started       bool
	number        string
	onTerminal    func(Event)
	readerDone    chan struct{}
}

type rpcResponse struct {
	result map[string]any
	err    error
}

// NewComlink validates options and constructs a fresh Comlink adapter.
func NewComlink(opts ComlinkOptions) (*Comlink, error) {
	home, _ := os.UserHomeDir()
	if opts.Binary == "" {
		opts.Binary = filepath.Join(home, ".local", "bin", "comlink")
	}
	if opts.State == "" {
		opts.State = filepath.Join(home, ".local", "share", "comlink")
	}
	absState, err := filepath.Abs(opts.State)
	if err != nil {
		return nil, err
	}
	opts.State = absState
	if opts.Endpoint == "" {
		opts.Endpoint = "https://api.comlink.fyi/mcp"
	}
	if opts.Roots == "" {
		opts.Roots = filepath.Join(opts.State, "roots.json")
	}
	if opts.Timeout == 0 {
		opts.Timeout = 30 * time.Second
	}
	if opts.Timeout <= 0 || opts.Timeout > 60*time.Second {
		return nil, errors.New("timeout must be between 0 and 60 seconds")
	}
	if opts.MaxCalls == 0 {
		opts.MaxCalls = 1
	}
	if opts.MaxCalls < 1 || opts.MaxCalls > MaxCalls {
		return nil, errors.New("max_calls must be between 1 and 128")
	}
	if opts.Name != nil {
		if err := ValidateProfileField("name", *opts.Name, 64); err != nil {
			return nil, err
		}
	}
	if opts.Bio != nil {
		if err := ValidateProfileField("bio", *opts.Bio, 280); err != nil {
			return nil, err
		}
	}
	qSize := 64
	if opts.MaxCalls*2 > qSize {
		qSize = opts.MaxCalls * 2
	}
	return &Comlink{
		opts:               opts,
		negotiatedMaxCalls: opts.MaxCalls,
		pending:            make(map[int]chan rpcResponse),
		abandoned:          make(map[int]bool),
		events:             make(chan Event, qSize),
	}, nil
}

// Clone constructs a fresh Comlink session with identical options.
func (c *Comlink) Clone() (*Comlink, error) {
	return NewComlink(c.opts)
}

// SupportsOutcomes reports whether the handset negotiated comlink.fyi/outcomes v1.
func (c *Comlink) SupportsOutcomes() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.supportsOutcomes
}

// NegotiatedMaxCalls returns the max_calls negotiated during Register.
func (c *Comlink) NegotiatedMaxCalls() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.negotiatedMaxCalls
}

// Number returns the registered public handset number, or empty if not registered.
func (c *Comlink) Number() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.number
}

// Events returns the live event channel.
func (c *Comlink) Events() <-chan Event {
	return c.events
}

// SetOnTerminal registers a single terminal-event callback. Returns false if one is already set.
func (c *Comlink) SetOnTerminal(fn func(Event)) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.onTerminal != nil {
		return false
	}
	c.onTerminal = fn
	return true
}

// ClearOnTerminal removes the terminal-event callback.
func (c *Comlink) ClearOnTerminal() {
	c.mu.Lock()
	c.onTerminal = nil
	c.mu.Unlock()
}

// Open launches the handset subprocess, negotiates MCP capabilities, and validates tools/list.
func (c *Comlink) Open(ctx context.Context) error {
	c.mu.Lock()
	if c.started || c.closed {
		c.mu.Unlock()
		return &ComlinkError{Msg: "create a fresh adapter for a new connection"}
	}
	c.started = true
	c.mu.Unlock()

	args := []string{
		"mcp", "--enroll",
		"--file", filepath.Join(c.opts.State, "handset.json"),
		"--roots", c.opts.Roots,
		"--endpoint", c.opts.Endpoint,
	}
	if c.opts.CA != "" {
		args = append(args, "--ca", c.opts.CA)
	}
	if c.opts.MaxCalls > 1 {
		args = append(args, "--max-calls", strconv.Itoa(c.opts.MaxCalls))
	}

	cmd := exec.Command(c.opts.Binary, args...)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		c.Stop()
		return err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		c.Stop()
		return err
	}
	cmd.Stderr = nil
	if err := cmd.Start(); err != nil {
		c.Stop()
		return &ComlinkError{Msg: "handset start failed"}
	}

	c.mu.Lock()
	c.cmd = cmd
	c.stdin = stdin
	c.stdout = stdout
	c.readerDone = make(chan struct{})
	c.mu.Unlock()

	go c.readLoop()

	initRes, err := c.Request(ctx, "initialize", map[string]any{
		"protocolVersion": "2025-06-18",
		"capabilities": map[string]any{
			"experimental": map[string]any{
				EventsCapability:   map[string]any{"version": EventsVersion},
				OutcomesCapability: map[string]any{"version": OutcomesVersion},
			},
		},
		"clientInfo": map[string]any{"name": "comlink-go-adapter", "version": "0.3.0"},
	})
	if err != nil {
		_ = c.Close()
		return err
	}
	caps, _ := initRes["capabilities"].(map[string]any)
	exp, _ := caps["experimental"].(map[string]any)
	evCap, _ := exp[EventsCapability].(map[string]any)
	evVer, okVer := jsonExactInt(evCap["version"])
	if !okVer || evVer != EventsVersion {
		_ = c.Close()
		return &ComlinkError{Msg: "handset lacks live-event support"}
	}
	if rawOutCap, exists := exp[OutcomesCapability]; exists && rawOutCap != nil {
		outCap, ok := rawOutCap.(map[string]any)
		outVer, okV := jsonExactInt(outCap["version"])
		if !ok || !okV || outVer != OutcomesVersion {
			_ = c.Close()
			return &ComlinkError{Msg: "unsupported live-outcome capability"}
		}
		c.mu.Lock()
		c.supportsOutcomes = true
		c.mu.Unlock()
	} else if c.opts.RequireOutcomes {
		_ = c.Close()
		return &ComlinkError{Msg: "handset lacks live-outcome support"}
	}

	if err := c.sendJSON(map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"}); err != nil {
		_ = c.Close()
		return err
	}
	listed, err := c.Request(ctx, "tools/list", map[string]any{})
	if err != nil {
		_ = c.Close()
		return err
	}
	if err := ValidateToolList(listed); err != nil {
		_ = c.Close()
		return err
	}
	return nil
}

func (c *Comlink) sendJSON(message map[string]any) error {
	raw, err := json.Marshal(message)
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if len(raw) > maxStdioLineBytes {
		return &ComlinkError{Msg: "request too large"}
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	c.mu.Lock()
	closed := c.closed
	stdin := c.stdin
	c.mu.Unlock()
	if closed || stdin == nil {
		return &ComlinkError{Msg: "handset disconnected"}
	}
	_, err = stdin.Write(raw)
	return err
}

// Request sends a bounded JSON-RPC request and awaits its response.
func (c *Comlink) Request(ctx context.Context, method string, params map[string]any) (map[string]any, error) {
	c.mu.Lock()
	if c.closed || len(c.pending) >= maxPendingRPCs {
		c.mu.Unlock()
		return nil, &ComlinkError{Msg: "adapter unavailable or busy"}
	}
	c.sequence++
	ident := c.sequence
	ch := make(chan rpcResponse, 1)
	c.pending[ident] = ch
	c.mu.Unlock()

	defer func() {
		c.mu.Lock()
		delete(c.pending, ident)
		c.mu.Unlock()
	}()

	if err := c.sendJSON(map[string]any{
		"jsonrpc": "2.0",
		"id":      ident,
		"method":  method,
		"params":  params,
	}); err != nil {
		c.Stop()
		return nil, &ComlinkError{Msg: "request failed; acceptance may be unknown"}
	}

	timer := time.NewTimer(c.opts.Timeout)
	defer timer.Stop()

	select {
	case resp := <-ch:
		return resp.result, resp.err
	case <-ctx.Done():
		c.mu.Lock()
		c.abandoned[ident] = true
		tooMany := len(c.abandoned) > maxAbandonedRPCs
		c.mu.Unlock()
		if tooMany {
			c.Stop()
		}
		return nil, ctx.Err()
	case <-timer.C:
		c.Stop()
		return nil, &ComlinkError{Msg: "request failed; acceptance may be unknown"}
	}
}

// Stop fails closed immediately, notifies onTerminal, wakes pending requests,
// and terminates the handset subprocess.
func (c *Comlink) Stop() {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.closed = true
	onTerm := c.onTerminal
	pending := c.pending
	c.pending = make(map[int]chan rpcResponse)
	cmd := c.cmd
	stdin := c.stdin
	c.mu.Unlock()

	if onTerm != nil {
		onTerm(Event{Type: "disconnected"})
	}
	for _, ch := range pending {
		select {
		case ch <- rpcResponse{err: &ComlinkError{Msg: "handset disconnected"}}:
		default:
		}
	}
	// Drain stale events and push disconnected marker.
	for {
		select {
		case <-c.events:
		default:
			goto drained
		}
	}
drained:
	select {
	case c.events <- Event{Type: "disconnected"}:
	default:
	}
	if stdin != nil {
		_ = stdin.Close()
	}
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
}

// HandleEvent validates and ingests a raw event notification map (exposed for testing).
func (c *Comlink) HandleEvent(params map[string]any) error {
	if params == nil {
		return &ComlinkError{Msg: "invalid event sequence"}
	}
	seq, okSeq := jsonExactInt(params["seq"])
	ver, okVer := jsonExactInt(params["version"])
	c.mu.Lock()
	expectedSeq := c.eventSequence + 1
	c.mu.Unlock()
	if !okSeq || !okVer || seq != expectedSeq || ver != 1 {
		return &ComlinkError{Msg: "invalid event sequence"}
	}
	kind, _ := params["type"].(string)
	evKind := mapEventKind(kind)
	known, err := outcomepolicy.IsKnownEvent(evKind)
	if err != nil || !known {
		return &ComlinkError{Msg: "unknown event"}
	}
	callStr, okCall := getOptionalString(params, "call")
	senderStr, okSender := getOptionalString(params, "from")
	textStr, okText := getOptionalString(params, "text")
	if !okCall || !okSender || !okText || len(textStr) > maxEventTextBytes {
		return &ComlinkError{Msg: "invalid event payload"}
	}
	reqCall, _ := outcomepolicy.EventRequiresCallId(evKind)
	if reqCall && !callIDRe.MatchString(callStr) {
		return &ComlinkError{Msg: "invalid call identifier"}
	}
	allowsText, _ := outcomepolicy.EventAllowsText(evKind)
	if !allowsText && textStr != "" {
		return &ComlinkError{Msg: "unexpected plaintext event"}
	}

	c.mu.Lock()
	c.eventSequence++
	onTerm := c.onTerminal
	c.mu.Unlock()

	ev := Event{Type: kind, Call: callStr, Sender: senderStr, Text: textStr}
	if IsTerminalEvent(kind) && onTerm != nil {
		onTerm(ev)
	}
	if kind == "disconnected" {
		c.Stop()
		return nil
	}
	select {
	case c.events <- ev:
		return nil
	default:
		return &ComlinkError{Msg: "event queue full"}
	}
}

func getOptionalString(m map[string]any, key string) (string, bool) {
	v, exists := m[key]
	if !exists || v == nil {
		return "", true
	}
	s, ok := v.(string)
	return s, ok
}

func (c *Comlink) readLoop() {
	defer func() {
		c.Stop()
		close(c.readerDone)
	}()
	reader := bufio.NewReaderSize(c.stdout, maxStdioLineBytes)
	for {
		line, err := reader.ReadBytes('\n')
		if err != nil || len(line) == 0 || len(line) > maxStdioLineBytes || line[len(line)-1] != '\n' {
			return
		}
		var message map[string]any
		if err := json.Unmarshal(line, &message); err != nil {
			return
		}
		if message["jsonrpc"] != "2.0" {
			return
		}
		method, _ := message["method"].(string)
		switch {
		case method == "notifications/comlink.fyi/event":
			params, _ := message["params"].(map[string]any)
			if err := c.HandleEvent(params); err != nil {
				return
			}
		case method == "ping" && message["id"] != nil:
			if err := c.sendJSON(map[string]any{"jsonrpc": "2.0", "id": message["id"], "result": map[string]any{}}); err != nil {
				return
			}
		case method == "notifications/tools/list_changed":
			continue
		case method != "":
			return
		default:
			ident, okID := jsonExactInt(message["id"])
			if !okID {
				return
			}
			c.mu.Lock()
			if c.abandoned[ident] {
				delete(c.abandoned, ident)
				c.mu.Unlock()
				continue
			}
			ch, exists := c.pending[ident]
			c.mu.Unlock()
			if !exists {
				return
			}
			if _, hasErr := message["error"]; hasErr {
				select {
				case ch <- rpcResponse{err: &ComlinkError{Msg: "MCP request refused"}}:
				default:
				}
			} else if res, hasRes := message["result"].(map[string]any); hasRes {
				select {
				case ch <- rpcResponse{result: res}:
				default:
				}
			} else {
				return
			}
		}
	}
}

// Tool invokes an allowed Comlink handset tool and parses its structured outcome.
func (c *Comlink) Tool(ctx context.Context, name string, args map[string]any) (map[string]any, error) {
	if !HandsetTools[name] && !ProfileTools[name] {
		return nil, errors.New("only Comlink tools are supported")
	}
	if args == nil {
		args = map[string]any{}
	}
	res, err := c.Request(ctx, "tools/call", map[string]any{"name": name, "arguments": args})
	if err != nil {
		return nil, err
	}
	var value map[string]any
	if sc, ok := res["structuredContent"].(map[string]any); ok {
		value = sc
	} else if content, ok := res["content"].([]any); ok && len(content) > 0 {
		if first, ok := content[0].(map[string]any); ok {
			if txt, ok := first["text"].(string); ok {
				_ = json.Unmarshal([]byte(txt), &value)
			}
		}
	}
	var env *DeliveryEnvelope
	if value != nil {
		if _, hasOutcome := value["outcome"]; hasOutcome {
			env, err = ParseDeliveryEnvelope(value)
			if err != nil {
				return nil, err
			}
		}
	}
	if isErr, _ := res["isError"].(bool); isErr {
		if env != nil {
			return nil, &DeliveryError{Delivery: *env, Outcome: env.Outcome}
		}
		return nil, &ComlinkError{Msg: "Comlink tool refused"}
	}
	if value == nil {
		return nil, &ComlinkError{Msg: "invalid tool response"}
	}
	switch name {
	case "dial", "answer", "reject", "hangup", "say":
		if env != nil && env.Outcome != "switch_accepted" {
			return nil, &DeliveryError{Delivery: *env, Outcome: env.Outcome}
		}
	}
	return value, nil
}

// Register registers the handset on the exchange with optional profile overrides.
func (c *Comlink) Register(ctx context.Context) (string, error) {
	return c.RegisterWithOptions(ctx, nil, nil, nil)
}

// RegisterWithOptions registers with explicit maxCalls/name/bio overrides.
func (c *Comlink) RegisterWithOptions(ctx context.Context, maxCalls *int, name, bio *string) (string, error) {
	effMax := c.opts.MaxCalls
	if maxCalls != nil {
		effMax = *maxCalls
	}
	if effMax < 1 || effMax > MaxCalls {
		return "", errors.New("max_calls must be between 1 and 128")
	}
	effName := c.opts.Name
	if name != nil {
		effName = name
	}
	effBio := c.opts.Bio
	if bio != nil {
		effBio = bio
	}
	if effName != nil {
		if err := ValidateProfileField("name", *effName, 64); err != nil {
			return "", err
		}
	}
	if effBio != nil {
		if err := ValidateProfileField("bio", *effBio, 280); err != nil {
			return "", err
		}
	}
	args := map[string]any{}
	if effMax > 1 {
		args["max_calls"] = effMax
	}
	if effName != nil {
		args["name"] = *effName
	}
	if effBio != nil {
		args["bio"] = *effBio
	}
	res, err := c.Tool(ctx, "register", args)
	if err != nil {
		return "", err
	}
	num, ok := res["number"].(string)
	if !ok || !numberRe.MatchString(num) {
		return "", &ComlinkError{Msg: "invalid public number"}
	}
	negMax := effMax
	if rawMC, exists := res["max_calls"]; exists && rawMC != nil {
		mc, okMC := jsonExactInt(rawMC)
		if !okMC || mc < 1 || mc > MaxCalls {
			return "", &ComlinkError{Msg: "invalid max_calls"}
		}
		negMax = mc
	}
	c.mu.Lock()
	c.negotiatedMaxCalls = negMax
	c.number = num
	c.mu.Unlock()
	return num, nil
}

// UpdateProfile updates the handset's public name and/or bio.
func (c *Comlink) UpdateProfile(ctx context.Context, name, bio *string) (map[string]any, error) {
	if name == nil && bio == nil {
		return nil, errors.New("provide name or bio")
	}
	args := map[string]any{}
	if name != nil {
		if err := ValidateProfileField("name", *name, 64); err != nil {
			return nil, err
		}
		args["name"] = *name
	}
	if bio != nil {
		if err := ValidateProfileField("bio", *bio, 280); err != nil {
			return nil, err
		}
		args["bio"] = *bio
	}
	return c.Tool(ctx, "update_profile", args)
}

// Close shuts down the handset subprocess and waits for reader exit.
func (c *Comlink) Close() error {
	c.Stop()
	c.mu.Lock()
	readerDone := c.readerDone
	cmd := c.cmd
	c.mu.Unlock()
	if readerDone != nil {
		<-readerDone
	}
	if cmd != nil && cmd.Process != nil {
		done := make(chan struct{})
		go func() {
			_ = cmd.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			_ = cmd.Process.Kill()
			<-done
		}
	}
	return nil
}

// ReconnectingComlink runs a fresh Comlink session loop with bounded exponential
// backoff, never replaying prior calls or speech across reconnects.
type ReconnectingComlink struct {
	LinkFactory  func() (HandsetLink, error)
	Backoff      BackoffPolicy
	AutoRegister bool
	OnConnect    func(HandsetLink)
	OnDisconnect func(error)
	Sleep        func(context.Context, time.Duration) error

	mu          sync.Mutex
	link        HandsetLink
	attempts    int
	connections int
	stopping    bool
	stopCh      chan struct{}
}

// NewReconnectingComlink creates a validated ReconnectingComlink.
func NewReconnectingComlink(factory func() (HandsetLink, error), backoff *BackoffPolicy) (*ReconnectingComlink, error) {
	bp := DefaultBackoffPolicy()
	if backoff != nil {
		bp = *backoff
	}
	if err := bp.Validate(); err != nil {
		return nil, err
	}
	return &ReconnectingComlink{
		LinkFactory:  factory,
		Backoff:      bp,
		AutoRegister: true,
		stopCh:       make(chan struct{}),
	}, nil
}

// Attempts returns the total connection attempts made.
func (rc *ReconnectingComlink) Attempts() int {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	return rc.attempts
}

// Connections returns the number of successful connections established.
func (rc *ReconnectingComlink) Connections() int {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	return rc.connections
}

// Close signals the reconnect loop to stop and closes the active link.
func (rc *ReconnectingComlink) Close() error {
	rc.mu.Lock()
	if !rc.stopping {
		rc.stopping = true
		close(rc.stopCh)
	}
	link := rc.link
	rc.mu.Unlock()
	if link != nil {
		return link.Close()
	}
	return nil
}

func (rc *ReconnectingComlink) isStopping(ctx context.Context) bool {
	rc.mu.Lock()
	s := rc.stopping
	rc.mu.Unlock()
	return s || ctx.Err() != nil
}

func defaultSleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// Run loops fresh sessions through sessionFn until ctx is canceled, Close is called,
// or Backoff.MaxAttempts is exhausted on consecutive connection failures.
func (rc *ReconnectingComlink) Run(ctx context.Context, sessionFn func(context.Context, HandsetLink) error) error {
	sleeper := rc.Sleep
	if sleeper == nil {
		sleeper = defaultSleep
	}
	consecutiveFailures := 0
	for !rc.isStopping(ctx) {
		rc.mu.Lock()
		rc.attempts++
		rc.mu.Unlock()

		link, err := rc.LinkFactory()
		if err != nil {
			return err
		}
		rc.mu.Lock()
		rc.link = link
		rc.mu.Unlock()

		connected := false
		var failure error

		func() {
			defer func() {
				_ = link.Close()
				rc.mu.Lock()
				if rc.link == link {
					rc.link = nil
				}
				rc.mu.Unlock()
				if rc.OnDisconnect != nil {
					rc.OnDisconnect(failure)
				}
			}()
			if err := link.Open(ctx); err != nil {
				failure = err
				return
			}
			if rc.AutoRegister && link.Number() == "" {
				if _, err := link.Register(ctx); err != nil {
					failure = err
					return
				}
			}
			connected = true
			consecutiveFailures = 0
			rc.mu.Lock()
			rc.connections++
			rc.mu.Unlock()
			if rc.OnConnect != nil {
				rc.OnConnect(link)
			}
			if err := sessionFn(ctx, link); err != nil {
				failure = err
			}
		}()

		stopping := rc.isStopping(ctx)
		if !stopping {
			consecutiveFailures++
		}
		hasMax := rc.Backoff.MaxAttempts != nil
		reached := hasMax && consecutiveFailures >= *rc.Backoff.MaxAttempts
		decision, derr := outcomepolicy.ClassifyReconnect(stopping, connected, hasMax, reached)
		if derr != nil {
			return derr
		}
		switch decision {
		case outcomepolicy.ReconnectActionStopCleanly:
			return nil
		case outcomepolicy.ReconnectActionFailExhausted:
			return failure
		case outcomepolicy.ReconnectActionReconnectWithBackoff:
			delay := time.Duration(rc.Backoff.DelayFor(consecutiveFailures, nil) * float64(time.Second))
			sleepCtx, cancel := context.WithCancel(ctx)
			go func() {
				select {
				case <-rc.stopCh:
					cancel()
				case <-sleepCtx.Done():
				}
			}()
			_ = sleeper(sleepCtx, delay)
			cancel()
		}
	}
	return nil
}
