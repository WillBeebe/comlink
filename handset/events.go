package handset

import (
	"github.com/WillBeebe/comlink/delivery"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// EventCapability is negotiated at initialization by the supported local
// runtime adapter. Call content is never a diagnostic logging notification.
const EventCapability = "comlink.fyi/events"
const EventNotification = "notifications/comlink.fyi/event"
const EventVersion = 1

// LiveEvent contains only authenticated endpoint information. Seq increases
// across one local MCP session, independently of each Nex circuit's sequence.
// The receiver must process events in RAM and cancel call work on disconnect.
type LiveEvent struct {
	Version int    `json:"version"`
	Seq     uint64 `json:"seq"`
	Type    string `json:"type"`
	Call    string `json:"call,omitempty"`
	From    string `json:"from,omitempty"`
	Text    string `json:"text,omitempty"`
}

// RuntimeCapabilities is the required local MCP client contract.
func RuntimeCapabilities() *mcp.ClientCapabilities {
	return &mcp.ClientCapabilities{Experimental: map[string]any{
		EventCapability:     map[string]int{"version": EventVersion},
		delivery.Capability: map[string]int{"version": delivery.Version},
	}}
}
