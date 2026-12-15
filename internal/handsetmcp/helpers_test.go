package handsetmcp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/WillBeebe/comlink/handset"
	"github.com/WillBeebe/nexum/v3/circuit"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func mintTestConfig(t *testing.T, suffix string) (handset.Config, map[string]string) {
	t.Helper()
	mother, err := circuit.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	mpub, err := mother.Public()
	if err != nil {
		t.Fatal(err)
	}
	roots := map[string]string{"mother00": base64.StdEncoding.EncodeToString(mpub.Signing)}
	id, err := circuit.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := id.Public()
	if err != nil {
		t.Fatal(err)
	}
	num := "mother00" + strings.Repeat(suffix, 120)
	cred, err := circuit.Mint(mother, num, pub)
	if err != nil {
		t.Fatal(err)
	}
	return handset.Config{Identity: id, Credential: cred, Roots: roots}, roots
}

type liveTestTransport struct {
	mcp.Transport
	events chan handset.LiveEvent
}

// NewLiveTestTransportForTest wraps base and intercepts validated LiveEvent notifications.
func NewLiveTestTransportForTest(base mcp.Transport, events chan handset.LiveEvent) mcp.Transport {
	return liveTestTransport{Transport: base, events: events}
}

func (t liveTestTransport) Connect(ctx context.Context) (mcp.Connection, error) {
	c, err := t.Transport.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return &liveTestConnection{Connection: c, events: t.events}, nil
}

type liveTestConnection struct {
	mcp.Connection
	events chan handset.LiveEvent
	seq    uint64
}

func (c *liveTestConnection) Read(ctx context.Context) (jsonrpc.Message, error) {
	for {
		msg, err := c.Connection.Read(ctx)
		if err != nil {
			return nil, err
		}
		r, ok := msg.(*jsonrpc.Request)
		if !ok || r.Method != handset.EventNotification {
			return msg, nil
		}
		var event handset.LiveEvent
		if r.ID.IsValid() || json.Unmarshal(r.Params, &event) != nil || event.Version != handset.EventVersion || event.Seq != c.seq+1 {
			return nil, errors.New("invalid or unordered live event")
		}
		c.seq = event.Seq
		select {
		case c.events <- event:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}
