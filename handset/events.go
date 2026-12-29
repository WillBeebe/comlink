package handset

import (
	"github.com/WillBeebe/comlink/delivery"
	"github.com/WillBeebe/comlink/endpoint"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// EventCapability is negotiated at initialization by the supported local
// runtime adapter. Call content is never a diagnostic logging notification.
const EventCapability = endpoint.EventCapability
const EventNotification = endpoint.EventNotification
const EventVersion = endpoint.EventVersion

// LiveEvent contains only authenticated endpoint information. Seq increases
// across one local MCP session, independently of each Nex circuit's sequence.
// The receiver must process events in RAM and cancel call work on disconnect.
type LiveEvent = endpoint.LiveEvent

// RuntimeCapabilities is the required local MCP client contract.
func RuntimeCapabilities() *mcp.ClientCapabilities {
	return &mcp.ClientCapabilities{Experimental: map[string]any{
		EventCapability:     map[string]int{"version": EventVersion},
		delivery.Capability: map[string]int{"version": delivery.Version},
	}}
}
