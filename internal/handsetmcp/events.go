package handsetmcp

import (
	"context"
	"encoding/json"
	"errors"
	"sync"

	"github.com/WillBeebe/comlink/delivery"
	"github.com/WillBeebe/comlink/handset"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func supportsEvents(session *mcp.ServerSession) bool {
	return experimentalVersion(session, handset.EventCapability) == handset.EventVersion
}

func supportsOutcomes(session *mcp.ServerSession) bool {
	return experimentalVersion(session, delivery.Capability) == delivery.Version
}

func experimentalVersion(session *mcp.ServerSession, name string) int {
	p := session.InitializeParams()
	if p == nil || p.Capabilities == nil {
		return 0
	}
	raw, err := json.Marshal(p.Capabilities.Experimental[name])
	if err != nil {
		return 0
	}
	var capability struct {
		Version int `json:"version"`
	}
	if json.Unmarshal(raw, &capability) != nil {
		return 0
	}
	return capability.Version
}

// eventTransport uses the SDK's concurrency-safe transport interface to send
// the negotiated extension. It is used only with a single local stdio session.
type eventTransport struct {
	mcp.Transport
	mu   sync.Mutex
	conn mcp.Connection
}

func (t *eventTransport) Connect(ctx context.Context) (mcp.Connection, error) {
	conn, err := t.Transport.Connect(ctx)
	if err != nil {
		return nil, err
	}
	t.mu.Lock()
	t.conn = conn
	t.mu.Unlock()
	return conn, nil
}

func (t *eventTransport) send(ctx context.Context, event handset.LiveEvent) error {
	raw, err := json.Marshal(event)
	if err != nil {
		return errors.New("invalid live event")
	}
	t.mu.Lock()
	conn := t.conn
	t.mu.Unlock()
	if conn == nil {
		return errors.New("local event connection unavailable")
	}
	// The SDK's stdio writer checks the context before Write, but a blocked
	// pipe write needs an explicit Close to release it after cancellation.
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	err = conn.Write(ctx, &jsonrpc.Request{Method: handset.EventNotification, Params: raw})
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

// toolError returns an MCP CallToolResult with IsError=true, a legacy plain
// TextContent message, and the structured HandsetError payload.
func toolError(err error) (*mcp.CallToolResult, any, error) {
	he := handset.AsError(err)
	return &mcp.CallToolResult{
		IsError: true,
		Content: []mcp.Content{&mcp.TextContent{Text: he.Message}},
	}, he, nil
}
