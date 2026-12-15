package handsetmcp

import (
	"context"
	"errors"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/WillBeebe/comlink/handset"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestEventSendDeadlineUnblocksStalledWriter(t *testing.T) {
	// IOTransport has the same writer path as stdio. It does not interrupt a
	// Write when its context expires; closing the owned pipe must do that.
	input, inputWriter := io.Pipe()
	outputReader, output := io.Pipe()
	t.Cleanup(func() { _ = inputWriter.Close(); _ = outputReader.Close() })
	transport := &eventTransport{Transport: &mcp.IOTransport{Reader: input, Writer: output}}
	conn, err := transport.Connect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	finished := make(chan error, 1)
	go func() {
		finished <- transport.send(ctx, handset.LiveEvent{Version: 1, Seq: 1, Type: "say", Text: "transient"})
	}()
	select {
	case err := <-finished:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("stalled event send returned %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("event send retained plaintext after its deadline")
	}
}

type capturingEventConnection struct {
	mcp.Connection
	mu      sync.Mutex
	message jsonrpc.Message
	closed  bool
}

func (c *capturingEventConnection) Write(_ context.Context, message jsonrpc.Message) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.message = message
	return nil
}

func (c *capturingEventConnection) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	return nil
}

func TestSuccessfulEventSendDoesNotCloseHealthyConnection(t *testing.T) {
	conn := &capturingEventConnection{}
	transport := &eventTransport{conn: conn}
	ctx, cancel := context.WithCancel(context.Background())
	if err := transport.send(ctx, handset.LiveEvent{Version: 1, Seq: 1, Type: "ring"}); err != nil {
		t.Fatal(err)
	}
	cancel()
	conn.mu.Lock()
	defer conn.mu.Unlock()
	if conn.closed {
		t.Fatal("successful send left a cancellation hook on the connection")
	}
	req, ok := conn.message.(*jsonrpc.Request)
	if !ok || req.ID.IsValid() || req.Method != handset.EventNotification {
		t.Fatal("live event was not a JSON-RPC notification")
	}
}
