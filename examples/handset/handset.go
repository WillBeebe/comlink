// Package handset implements a minimal synchronous MCP event adapter for Comlink examples.
// No model calls or transcript logging. Single-threaded caller only; use a production host
// for concurrent model work.
package handset

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"sync"
	"time"

	"github.com/WillBeebe/comlink/examples/policy"
)

// ErrRefused indicates the MCP server or tool explicitly refused an operation.
var ErrRefused = errors.New("MCP refused")

const (
	maxLineBytes  = 65536
	responseCap   = 64
	maxEventQueue = 32
)

var coreTools = map[string]bool{
	"register": true,
	"whois":    true,
	"dial":     true,
	"answer":   true,
	"reject":   true,
	"say":      true,
	"hangup":   true,
}

// Handset wraps a Comlink MCP subprocess over JSON-RPC 2.0 line-delimited stdio.
type Handset struct {
	cmd           *exec.Cmd
	stdin         io.WriteCloser
	stdout        io.ReadCloser
	responses     chan map[string]any
	events        []map[string]any
	sequence      int
	eventSequence int
	stopped       chan struct{}
	stopOnce      sync.Once
	readerDone    chan struct{}
}

// Open starts the Comlink MCP subprocess and begins reading JSON-RPC messages.
func Open(binary, profile, roots, endpoint, ca string) (*Handset, error) {
	args := []string{
		"mcp", "--enroll",
		"--file", profile,
		"--roots", roots,
		"--endpoint", endpoint,
	}
	if ca != "" {
		args = append(args, "--ca", ca)
	}
	cmd := exec.Command(binary, args...)
	cmd.Stderr = io.Discard
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		_ = stdout.Close()
		return nil, err
	}
	h := newWithPipes(cmd, stdin, stdout)
	return h, nil
}

// NewFromPipes creates a Handset backed by arbitrary reader/writer pipes (useful for testing).
func NewFromPipes(stdin io.WriteCloser, stdout io.ReadCloser) *Handset {
	return newWithPipes(nil, stdin, stdout)
}

func newWithPipes(cmd *exec.Cmd, stdin io.WriteCloser, stdout io.ReadCloser) *Handset {
	h := &Handset{
		cmd:        cmd,
		stdin:      stdin,
		stdout:     stdout,
		responses:  make(chan map[string]any, responseCap),
		stopped:    make(chan struct{}),
		readerDone: make(chan struct{}),
	}
	go h.readLoop()
	return h
}

func (h *Handset) markStopped() {
	h.stopOnce.Do(func() {
		close(h.stopped)
	})
}

func (h *Handset) isStopped() bool {
	select {
	case <-h.stopped:
		return true
	default:
		return false
	}
}

func (h *Handset) readLoop() {
	defer close(h.readerDone)
	defer h.markStopped()
	reader := bufio.NewReaderSize(h.stdout, maxLineBytes+1)
	for !h.isStopped() {
		line, err := reader.ReadBytes('\n')
		if len(line) == 0 || len(line) > maxLineBytes || line[len(line)-1] != '\n' {
			return
		}
		var msg map[string]any
		if jsonErr := json.Unmarshal(line, &msg); jsonErr != nil {
			return
		}
		select {
		case h.responses <- msg:
		case <-time.After(2 * time.Second):
			return
		case <-h.stopped:
			return
		}
		if err != nil {
			return
		}
	}
}

func (h *Handset) receive(deadline time.Time) (map[string]any, error) {
	for time.Now().Before(deadline) {
		remaining := time.Until(deadline)
		if remaining > 200*time.Millisecond {
			remaining = 200 * time.Millisecond
		}
		if remaining < 10*time.Millisecond {
			remaining = 10 * time.Millisecond
		}
		timer := time.NewTimer(remaining)
		select {
		case msg := <-h.responses:
			timer.Stop()
			return msg, nil
		case <-timer.C:
			if h.isStopped() {
				// Drain any buffered message before failing.
				select {
				case msg := <-h.responses:
					return msg, nil
				default:
					return nil, errors.New("handset stopped")
				}
			}
		}
	}
	return nil, errors.New("handset deadline exceeded")
}

func (h *Handset) send(msg map[string]any) error {
	raw, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	_, err = h.stdin.Write(raw)
	return err
}

func classifyNotification(msg map[string]any) policy.NotificationMethod {
	method, _ := msg["method"].(string)
	if method == "" {
		return policy.NotificationMethodMethodNone
	}
	switch method {
	case "notifications/tools/list_changed":
		return policy.NotificationMethodMethodToolsListChanged
	case "ping":
		if _, hasID := msg["id"]; hasID {
			return policy.NotificationMethodMethodPingWithId
		}
		return policy.NotificationMethodMethodOther
	case "notifications/comlink.fyi/event":
		return policy.NotificationMethodMethodComlinkEvent
	default:
		return policy.NotificationMethodMethodOther
	}
}

func asInt(v any) (int, bool) {
	switch n := v.(type) {
	case float64:
		return int(n), float64(int(n)) == n
	case int:
		return n, true
	case int64:
		return int(n), true
	default:
		return 0, false
	}
}

func (h *Handset) incoming(msg map[string]any) (bool, error) {
	act, err := policy.EvaluateNotification(classifyNotification(msg))
	if err != nil {
		return false, err
	}
	switch act {
	case policy.NotificationActionNotNotification:
		return false, nil
	case policy.NotificationActionIgnoreNotification:
		return true, nil
	case policy.NotificationActionReplyPing:
		if err := h.send(map[string]any{"jsonrpc": "2.0", "id": msg["id"], "result": map[string]any{}}); err != nil {
			return false, err
		}
		return true, nil
	case policy.NotificationActionRecordEvent:
		ev, _ := msg["params"].(map[string]any)
		ver, okVer := asInt(ev["version"])
		seq, okSeq := asInt(ev["seq"])
		verdict, err := policy.EvaluateEventFrame(
			okVer && ver == 1,
			okSeq && seq == h.eventSequence+1,
			len(h.events) < maxEventQueue,
		)
		if err != nil {
			return false, err
		}
		if verdict != policy.EventVerdictEventAccept {
			return false, errors.New("invalid event stream")
		}
		h.eventSequence++
		h.events = append(h.events, ev)
		return true, nil
	default:
		return false, errors.New("unexpected notification")
	}
}

// Request sends a JSON-RPC request and waits up to 30 seconds for its matching response.
func (h *Handset) Request(method string, params map[string]any) (map[string]any, error) {
	h.sequence++
	identity := h.sequence
	if err := h.send(map[string]any{
		"jsonrpc": "2.0",
		"id":      identity,
		"method":  method,
		"params":  params,
	}); err != nil {
		return nil, err
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		resp, err := h.receive(deadline)
		if err != nil {
			return nil, err
		}
		handled, err := h.incoming(resp)
		if err != nil {
			return nil, err
		}
		if handled {
			continue
		}
		id, ok := asInt(resp["id"])
		if !ok || id != identity {
			return nil, errors.New("unexpected response")
		}
		if _, hasErr := resp["error"]; hasErr {
			return nil, fmt.Errorf("%w: MCP refused", ErrRefused)
		}
		result, _ := resp["result"].(map[string]any)
		if result == nil {
			result = map[string]any{}
		}
		return result, nil
	}
}

// Register initializes the MCP session, verifies the core tool set (allowing optional tools),
// and invokes register, returning the public Comlink number.
func (h *Handset) Register() (string, error) {
	return h.register(false)
}

// RegisterStrict initializes the MCP session and requires the exact 7 core tools before registering.
func (h *Handset) RegisterStrict() (string, error) {
	return h.register(true)
}

func (h *Handset) register(requireExact bool) (string, error) {
	initialized, err := h.Request("initialize", map[string]any{
		"protocolVersion": "2025-06-18",
		"capabilities": map[string]any{
			"experimental": map[string]any{
				"comlink.fyi/events": map[string]any{"version": 1},
			},
		},
		"clientInfo": map[string]any{
			"name":    "comlink-public-acceptance",
			"version": "1",
		},
	})
	if err != nil {
		return "", err
	}
	caps, _ := initialized["capabilities"].(map[string]any)
	exp, _ := caps["experimental"].(map[string]any)
	evCap, _ := exp["comlink.fyi/events"].(map[string]any)
	ver, ok := asInt(evCap["version"])
	if !ok || ver != 1 {
		return "", errors.New("MCP contract refused")
	}
	if err := h.send(map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"}); err != nil {
		return "", err
	}

	listed, err := h.Request("tools/list", map[string]any{})
	if err != nil {
		return "", err
	}
	rawTools, _ := listed["tools"].([]any)
	names := map[string]bool{}
	for _, item := range rawTools {
		if m, ok := item.(map[string]any); ok {
			if name, ok := m["name"].(string); ok {
				names[name] = true
			}
		}
	}
	hasAllCore := true
	for core := range coreTools {
		if !names[core] {
			hasAllCore = false
			break
		}
	}
	exactCoreOnly := hasAllCore && len(names) == len(coreTools)
	verdict, err := policy.EvaluateToolSet(hasAllCore, exactCoreOnly, requireExact)
	if err != nil {
		return "", err
	}
	if verdict != policy.ToolSetVerdictToolSetAccept {
		return "", errors.New("unexpected tools")
	}
	reg, err := h.Call("register", map[string]any{})
	if err != nil {
		return "", err
	}
	num, _ := reg["number"].(string)
	if num == "" {
		return "", errors.New("missing number in register response")
	}
	return num, nil
}

// Call invokes a Comlink MCP tool and returns its structured result map.
func (h *Handset) Call(name string, arguments map[string]any) (map[string]any, error) {
	if arguments == nil {
		arguments = map[string]any{}
	}
	res, err := h.Request("tools/call", map[string]any{
		"name":      name,
		"arguments": arguments,
	})
	if err != nil {
		return nil, err
	}
	if isErr, _ := res["isError"].(bool); isErr {
		return nil, fmt.Errorf("%w: tool refused", ErrRefused)
	}
	if sc, ok := res["structuredContent"].(map[string]any); ok && len(sc) > 0 {
		return sc, nil
	}
	content, _ := res["content"].([]any)
	if len(content) > 0 {
		if first, ok := content[0].(map[string]any); ok {
			if text, ok := first["text"].(string); ok {
				var parsed map[string]any
				if err := json.Unmarshal([]byte(text), &parsed); err != nil {
					return nil, err
				}
				return parsed, nil
			}
		}
	}
	return map[string]any{}, nil
}

// Event waits up to 25 seconds for an event matching both kind and call ID.
func (h *Handset) Event(kind, call string) (map[string]any, error) {
	deadline := time.Now().Add(25 * time.Second)
	for {
		for idx, ev := range h.events {
			evType, _ := ev["type"].(string)
			evCall, _ := ev["call"].(string)
			if evType == kind && evCall == call {
				h.events = append(h.events[:idx], h.events[idx+1:]...)
				return ev, nil
			}
		}
		msg, err := h.receive(deadline)
		if err != nil {
			return nil, err
		}
		handled, err := h.incoming(msg)
		if err != nil {
			return nil, err
		}
		if !handled {
			return nil, errors.New("unexpected event response")
		}
	}
}

// NextEvent returns the next queued or incoming Comlink event within timeout.
func (h *Handset) NextEvent(timeout time.Duration) (map[string]any, error) {
	if len(h.events) > 0 {
		ev := h.events[0]
		h.events = h.events[1:]
		return ev, nil
	}
	deadline := time.Now().Add(timeout)
	for {
		msg, err := h.receive(deadline)
		if err != nil {
			return nil, err
		}
		handled, err := h.incoming(msg)
		if err != nil {
			return nil, err
		}
		if !handled {
			return nil, errors.New("unexpected event response")
		}
		if len(h.events) > 0 {
			ev := h.events[0]
			h.events = h.events[1:]
			return ev, nil
		}
	}
}

// Close shuts down the handset subprocess and waits cleanly for the reader goroutine.
func (h *Handset) Close() error {
	_ = h.stdin.Close()
	if h.cmd != nil && h.cmd.Process != nil {
		done := make(chan error, 1)
		go func() { done <- h.cmd.Wait() }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			_ = h.cmd.Process.Kill()
			<-done
		}
	}
	h.markStopped()
	_ = h.stdout.Close()
	select {
	case <-h.readerDone:
	case <-time.After(3 * time.Second):
	}
	h.events = nil
	return nil
}
