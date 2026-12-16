// Package mcpdelivery adapts delivery.Envelope values into MCP tool results.
package mcpdelivery

import (
	"github.com/WillBeebe/comlink/delivery"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Result converts env into an MCP CallToolResult, setting IsError unless
// env.Outcome is delivery.SwitchAccepted.
func Result(env delivery.Envelope) (*mcp.CallToolResult, any, error) {
	if env.Outcome == delivery.SwitchAccepted {
		return nil, env, nil
	}
	return &mcp.CallToolResult{IsError: true}, env, nil
}
