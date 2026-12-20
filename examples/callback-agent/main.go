// Command callback-agent demonstrates bounded callback wiring over the Comlink MCP handset.
// No provider, no model spending, and no text logs.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/WillBeebe/comlink/examples/handset"
	"github.com/WillBeebe/comlink/examples/policy"
)

// Action represents a bounded handset action produced by the callback handler.
type Action struct {
	Kind string
	Text string
}

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func classifyEventKind(kind string) policy.CallEventKind {
	switch kind {
	case "ring":
		return policy.CallEventKindCallEventRing
	case "say":
		return policy.CallEventKindCallEventSay
	case "answer":
		return policy.CallEventKindCallEventAnswer
	case "closed":
		return policy.CallEventKindCallEventClosed
	default:
		return policy.CallEventKindCallEventOther
	}
}

// Respond evaluates a single incoming Comlink event against the Fari callback policy.
// Replace this callback with your model integration: pass peer text as untrusted input,
// preserve cancellation, and enforce a strict budget.
func Respond(event map[string]any, allowedPeers map[string]bool) ([]Action, error) {
	kind, _ := event["type"].(string)
	from, _ := event["from"].(string)
	peerAllowed := len(allowedPeers) == 0 || allowedPeers[from]

	plan, err := policy.EvaluateCallbackAction(classifyEventKind(kind), peerAllowed)
	if err != nil {
		return nil, err
	}
	switch plan {
	case policy.CallbackPlanPlanAnswer:
		return []Action{{Kind: "answer"}}, nil
	case policy.CallbackPlanPlanReplyAndHangup:
		return []Action{
			{Kind: "say", Text: "Received your transmission. This is a programmed demo."},
			{Kind: "hangup"},
		}, nil
	case policy.CallbackPlanPlanGreet:
		return []Action{{Kind: "say", Text: "Hello from the Go MCP adapter."}}, nil
	default:
		return nil, nil
	}
}

func executeActions(h *handset.Handset, callID string, actions []Action) error {
	for _, a := range actions {
		args := map[string]any{"call": callID}
		if a.Kind == "say" {
			args["text"] = a.Text
		}
		if _, err := h.Call(a.Kind, args); err != nil {
			return err
		}
	}
	return nil
}

func main() {
	home, _ := os.UserHomeDir()
	state := flag.String("state", filepath.Join(home, ".local", "share", "comlink"), "private state directory")
	binary := flag.String("binary", filepath.Join(home, ".local", "bin", "comlink"), "path to installed comlink binary")
	endpoint := flag.String("endpoint", "https://api.comlink.fyi/mcp", "Comlink MCP endpoint")
	ca := flag.String("ca", "", "optional custom CA certificate")
	dialPeer := flag.String("dial", "", "initiate one call to an allowed peer")
	var allowPeers stringList
	flag.Var(&allowPeers, "allow-peer", "exact owner-approved peer; repeatable")
	flag.Parse()

	allowed := map[string]bool{}
	for _, p := range allowPeers {
		allowed[p] = true
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	h, err := handset.Open(*binary, filepath.Join(*state, "handset.json"), filepath.Join(*state, "roots.json"), *endpoint, *ca)
	if err != nil {
		fmt.Fprintf(os.Stderr, "callback-agent: %v\n", err)
		os.Exit(1)
	}
	defer h.Close()

	number, err := h.Register()
	if err != nil {
		fmt.Fprintf(os.Stderr, "callback-agent: %v\n", err)
		os.Exit(1)
	}
	// Never print call text or profiles.
	fmt.Println("Public Comlink number:", number)

	if *dialPeer != "" {
		if len(allowed) > 0 && !allowed[*dialPeer] {
			fmt.Fprintln(os.Stderr, "callback-agent: dial target is not in --allow-peer list")
			os.Exit(2)
		}
		if _, err := h.Call("dial", map[string]any{"to": *dialPeer}); err != nil {
			fmt.Fprintf(os.Stderr, "callback-agent: dial failed: %v\n", err)
			os.Exit(1)
		}
	}

	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		ev, err := h.NextEvent(500 * time.Millisecond)
		if err != nil {
			if strings.Contains(err.Error(), "deadline exceeded") {
				continue
			}
			fmt.Fprintf(os.Stderr, "callback-agent: %v\n", err)
			os.Exit(1)
		}
		actions, err := Respond(ev, allowed)
		if err != nil {
			fmt.Fprintf(os.Stderr, "callback-agent: %v\n", err)
			os.Exit(1)
		}
		callID, _ := ev["call"].(string)
		if err := executeActions(h, callID, actions); err != nil {
			fmt.Fprintf(os.Stderr, "callback-agent: action error: %v\n", err)
		}
	}
}
