// Package delivery is the public live-call outcome contract.
// Outcomes exist only for the current request or session. They are not a
// conversation store, receipt log, or authority to replay speech.
package delivery

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	Capability = "comlink.fyi/outcomes"
	Version    = 1

	NotSubmitted   = "not_submitted"
	Refused        = "refused"
	SwitchAccepted = "switch_accepted"
	Unknown        = "unknown"
	CallClosed     = "call_closed"
	maxReasonRunes = 160
)

// Envelope is the packet-tool result. switch_accepted means only that this
// authenticated exchange accepted the packet on this live session.
type Envelope struct {
	Outcome string `json:"outcome"`
	Call    string `json:"call,omitempty"`
	Seq     uint64 `json:"seq,omitempty"`
	Reason  string `json:"reason,omitempty"`
}

// Error carries a classified outcome for a failed Dial/Act/rpc.
type Error struct {
	Envelope Envelope
	err      error
}

func (e *Error) Error() string {
	if e == nil || e.err == nil {
		return Unknown
	}
	return e.err.Error()
}

func (e *Error) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.err
}

func Wrap(env Envelope, err error) error {
	if err == nil {
		return nil
	}
	return &Error{Envelope: env, err: err}
}

func From(err error) Envelope {
	var classified *Error
	if errors.As(err, &classified) {
		return classified.Envelope
	}
	if err == nil {
		return Envelope{Outcome: SwitchAccepted}
	}
	return Envelope{Outcome: Unknown, Reason: BoundReason(err)}
}

func Bind(call string, seq uint64) Envelope {
	return Envelope{Call: call, Seq: seq}
}

func Accepted(call string, seq uint64) Envelope {
	return Envelope{Outcome: SwitchAccepted, Call: call, Seq: seq}
}

func Local(outcome, call string, seq uint64, err error) Envelope {
	return Envelope{Outcome: outcome, Call: call, Seq: seq, Reason: BoundReason(err)}
}

func BoundReason(err error) string {
	if err == nil {
		return ""
	}
	return boundText(err.Error())
}

func boundText(s string) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if r < 32 || r == 127 {
			continue
		}
		if n >= maxReasonRunes {
			break
		}
		b.WriteRune(r)
		n++
	}
	out := b.String()
	if !utf8.ValidString(out) {
		return ""
	}
	return out
}

func Parse(raw json.RawMessage) (Envelope, bool) {
	var env Envelope
	if len(raw) == 0 || json.Unmarshal(raw, &env) != nil || !validOutcome(env.Outcome) {
		return Envelope{}, false
	}
	env.Reason = boundText(env.Reason)
	return env, true
}

func validOutcome(outcome string) bool {
	switch outcome {
	case NotSubmitted, Refused, SwitchAccepted, Unknown, CallClosed:
		return true
	default:
		return false
	}
}

func Matches(env Envelope, call string, seq uint64) bool {
	if env.Call != "" && call != "" && env.Call != call {
		return false
	}
	if env.Seq != 0 && seq != 0 && env.Seq != seq {
		return false
	}
	return true
}

func Result(env Envelope) (*mcp.CallToolResult, any, error) {
	if env.Outcome == SwitchAccepted {
		return nil, env, nil
	}
	return &mcp.CallToolResult{IsError: true}, env, nil
}

func Classify(raw json.RawMessage, err error, expect Envelope, status int) Envelope {
	env := expect
	parsed, ok := Parse(raw)
	if err == nil {
		if ok && parsed.Outcome == SwitchAccepted && Matches(parsed, expect.Call, expect.Seq) {
			parsed.Reason = ""
			if parsed.Call == "" {
				parsed.Call = expect.Call
			}
			if parsed.Seq == 0 {
				parsed.Seq = expect.Seq
			}
			return parsed
		}
		return Local(Unknown, expect.Call, expect.Seq, errors.New("acknowledgment did not match this request"))
	}
	if ok && Matches(parsed, expect.Call, expect.Seq) {
		if parsed.Call == "" {
			parsed.Call = expect.Call
		}
		if parsed.Seq == 0 {
			parsed.Seq = expect.Seq
		}
		if parsed.Reason == "" {
			parsed.Reason = BoundReason(err)
		}
		if parsed.Outcome == SwitchAccepted {
			return Local(Unknown, expect.Call, expect.Seq, errors.New("acknowledgment did not match this request"))
		}
		return parsed
	}
	if unknownTransport(err, status) {
		return Local(Unknown, expect.Call, expect.Seq, err)
	}
	env.Outcome = Refused
	env.Reason = BoundReason(err)
	return env
}

func unknownTransport(err error, status int) bool {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	return status == 0 || status == 408 || status >= 500
}
