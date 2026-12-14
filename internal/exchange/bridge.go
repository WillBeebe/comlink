package exchange

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"os"
	"os/exec"
	"sync"
	"sync/atomic"
	"time"
)

type Bridge struct {
	cmd     *exec.Cmd
	input   io.WriteCloser
	write   sync.Mutex
	mu      sync.Mutex
	pending map[uint64]chan response
	events  func(string, json.RawMessage)
	counter atomic.Uint64
	done    chan struct{}
}
type response struct {
	ID      uint64          `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   string          `json:"error"`
	Session string          `json:"session"`
	Event   json.RawMessage `json:"event"`
	Ready   bool            `json:"ready"`
}

func Start(ctx context.Context, path, codec string, events func(string, json.RawMessage)) (*Bridge, error) {
	cmd := exec.CommandContext(ctx, path, codec)
	cmd.Env = append(os.Environ(), "ERL_CRASH_DUMP=/dev/null", "ERL_CRASH_DUMP_SECONDS=0")
	in, e := cmd.StdinPipe()
	if e != nil {
		return nil, e
	}
	out, e := cmd.StdoutPipe()
	if e != nil {
		return nil, e
	}
	// Do not forward Erlang crash reports: they can contain process messages.
	b := &Bridge{cmd: cmd, input: in, pending: map[uint64]chan response{}, events: events, done: make(chan struct{})}
	if e = cmd.Start(); e != nil {
		return nil, e
	}
	ready := make(chan bool, 1)
	go func() {
		defer close(b.done)
		scanner := bufio.NewScanner(out)
		scanner.Buffer(make([]byte, 4096), 262144)
		for scanner.Scan() {
			var r response
			if json.Unmarshal(scanner.Bytes(), &r) != nil {
				break
			}
			if r.Ready {
				select {
				case ready <- true:
				default:
				}
				continue
			}
			if len(r.Event) > 0 {
				b.events(r.Session, r.Event)
				continue
			}
			b.mu.Lock()
			ch := b.pending[r.ID]
			b.mu.Unlock()
			if ch != nil {
				select {
				case ch <- r:
				default:
				}
			}
		}
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()
	select {
	case <-ready:
		return b, nil
	case <-b.done:
		return nil, errors.New("exchange failed to start")
	case <-ctx.Done():
		b.Close()
		return nil, ctx.Err()
	}
}
func (b *Bridge) Close() {
	_ = b.input.Close()
	if b.cmd.Process != nil {
		_ = b.cmd.Process.Kill()
	}
	select {
	case <-b.done:
	case <-time.After(2 * time.Second):
	}
}
func (b *Bridge) Call(ctx context.Context, args map[string]any) (json.RawMessage, error) {
	id := b.counter.Add(1)
	payload := maps.Clone(args)
	if payload == nil {
		payload = map[string]any{}
	}
	payload["id"] = id
	raw, e := json.Marshal(payload)
	if e != nil {
		return nil, e
	}
	if len(raw) > 240000 {
		return nil, errors.New("packet too large")
	}
	ch := make(chan response, 1)
	b.mu.Lock()
	b.pending[id] = ch
	b.mu.Unlock()
	defer func() { b.mu.Lock(); delete(b.pending, id); b.mu.Unlock() }()
	b.write.Lock()
	_, e = b.input.Write(append(raw, '\n'))
	b.write.Unlock()
	if e != nil {
		return nil, e
	}
	select {
	case r := <-ch:
		if r.Error != "" {
			return nil, errors.New(r.Error)
		}
		return r.Result, nil
	case <-b.done:
		return nil, errors.New("exchange unavailable")
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
func (b *Bridge) Done() <-chan struct{} { return b.done }
