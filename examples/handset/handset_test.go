package handset

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"testing"
)

func startMockMCPServer(t *testing.T, extraTool bool) (*Handset, func()) {
	t.Helper()
	clientInR, clientInW := io.Pipe()
	serverOutR, serverOutW := io.Pipe()

	done := make(chan struct{})
	go func() {
		defer close(done)
		defer serverOutW.Close()
		scanner := bufio.NewScanner(clientInR)
		writeMsg := func(v map[string]any) {
			raw, _ := json.Marshal(v)
			_, _ = serverOutW.Write(append(raw, '\n'))
		}
		for scanner.Scan() {
			var req map[string]any
			if err := json.Unmarshal(scanner.Bytes(), &req); err != nil {
				return
			}
			method, _ := req["method"].(string)
			id := req["id"]
			switch method {
			case "initialize":
				writeMsg(map[string]any{
					"jsonrpc": "2.0",
					"id":      id,
					"result": map[string]any{
						"capabilities": map[string]any{
							"experimental": map[string]any{
								"comlink.fyi/events": map[string]any{"version": 1},
							},
						},
					},
				})
			case "notifications/initialized":
				// Send a ping and a tools/list_changed notification to verify incoming handling.
				writeMsg(map[string]any{"jsonrpc": "2.0", "method": "notifications/tools/list_changed"})
				writeMsg(map[string]any{"jsonrpc": "2.0", "id": 99, "method": "ping"})
			case "tools/list":
				tools := []any{
					map[string]any{"name": "register"},
					map[string]any{"name": "whois"},
					map[string]any{"name": "dial"},
					map[string]any{"name": "answer"},
					map[string]any{"name": "reject"},
					map[string]any{"name": "say"},
					map[string]any{"name": "hangup"},
				}
				if extraTool {
					tools = append(tools, map[string]any{"name": "my_number"})
				}
				writeMsg(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{"tools": tools}})
			case "tools/call":
				params, _ := req["params"].(map[string]any)
				name, _ := params["name"].(string)
				switch name {
				case "register":
					writeMsg(map[string]any{
						"jsonrpc": "2.0",
						"id":      id,
						"result": map[string]any{
							"structuredContent": map[string]any{"number": "0123456789abcdef"},
						},
					})
				case "dial":
					writeMsg(map[string]any{
						"jsonrpc": "2.0",
						"method":  "notifications/comlink.fyi/event",
						"params":  map[string]any{"version": 1, "seq": 1, "type": "ring", "call": "c1", "from": "peerA"},
					})
					writeMsg(map[string]any{
						"jsonrpc": "2.0",
						"id":      id,
						"result":  map[string]any{"structuredContent": map[string]any{"call": "c1"}},
					})
				case "reject_me":
					writeMsg(map[string]any{
						"jsonrpc": "2.0",
						"id":      id,
						"result":  map[string]any{"isError": true},
					})
				}
			}
		}
	}()

	h := NewFromPipes(clientInW, serverOutR)
	return h, func() {
		_ = h.Close()
		<-done
	}
}

func TestHandsetRegisterCallEventAndRefusal(t *testing.T) {
	h, cleanup := startMockMCPServer(t, true)
	defer cleanup()

	num, err := h.Register()
	if err != nil || num != "0123456789abcdef" {
		t.Fatalf("Register failed: num=%q err=%v", num, err)
	}
	res, err := h.Call("dial", map[string]any{"to": "peerA"})
	if err != nil || res["call"] != "c1" {
		t.Fatalf("dial failed: res=%+v err=%v", res, err)
	}
	ev, err := h.Event("ring", "c1")
	if err != nil || ev["from"] != "peerA" {
		t.Fatalf("Event failed: ev=%+v err=%v", ev, err)
	}
	if _, err := h.Call("reject_me", nil); !errors.Is(err, ErrRefused) {
		t.Fatalf("expected ErrRefused, got %v", err)
	}
}

func TestHandsetStrictRejectsOptionalTool(t *testing.T) {
	h, cleanup := startMockMCPServer(t, true)
	defer cleanup()
	if _, err := h.RegisterStrict(); err == nil {
		t.Fatalf("expected strict register to reject extra tool")
	}
}
