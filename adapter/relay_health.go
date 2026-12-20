package adapter

import (
	"regexp"
	"slices"
	"strings"

	"github.com/WillBeebe/comlink/adapter/outcomepolicy"
)

var relayHealthIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)

// RelayHealthMeta is strictly metadata-only delivery telemetry for advisory
// relay health routing. It intentionally excludes call IDs, sequence numbers,
// free-text reasons, peer names, prompts, and speech bodies.
type RelayHealthMeta struct {
	RelayID        string `json:"relay_id"`
	Outcome        string `json:"outcome"`
	Acked          bool   `json:"acked"`
	LatencyMS      uint16 `json:"latency_ms"`
	ZeroTranscript bool   `json:"zero_transcript"`
}

// RelayAdvisor supplies strictly advisory relay selection over a caller-owned
// candidate shortlist. Returning ("", nil) or any error means abstain, leaving
// the caller's incumbent relay and admission policy untouched.
type RelayAdvisor interface {
	AdviseRelay(candidates []string, incumbent string) (string, error)
}

// ExtractHealthMeta projects a DeliveryEnvelope into bounded, metadata-only
// RelayHealthMeta. It validates env.Outcome against outcomepolicy, discards
// env.Call, env.Seq, and env.Reason, and fails closed with *ComlinkError on
// invalid relay IDs or unrecognized outcome strings.
func ExtractHealthMeta(relayID string, env DeliveryEnvelope, latencyMS uint16) (RelayHealthMeta, error) {
	if !relayHealthIDRe.MatchString(relayID) {
		return RelayHealthMeta{}, &ComlinkError{Msg: "relay health: invalid relay identifier"}
	}
	mapped := mapOutcome(env.Outcome)
	if mapped == outcomepolicy.DeliveryOutcomeInvalidOutcome {
		return RelayHealthMeta{}, &ComlinkError{Msg: "relay health: invalid delivery outcome"}
	}
	acked, err := outcomepolicy.IsOutcomeAccepted(mapped, true)
	if err != nil {
		return RelayHealthMeta{}, &ComlinkError{Msg: "relay health: outcome classification failed"}
	}
	return RelayHealthMeta{
		RelayID:        relayID,
		Outcome:        env.Outcome,
		Acked:          acked,
		LatencyMS:      latencyMS,
		ZeroTranscript: true,
	}, nil
}

// GuardZeroTranscript rejects any live Event carrying speech text or payload
// event kinds ("say", "agreement") before it can reach relay health telemetry.
func GuardZeroTranscript(ev Event) error {
	if ev.Text != "" {
		return &ComlinkError{Msg: "relay health: zero-transcript boundary violated: non-empty event text"}
	}
	switch strings.ToLower(strings.TrimSpace(ev.Type)) {
	case "say", "agreement":
		return &ComlinkError{Msg: "relay health: zero-transcript boundary violated: speech/agreement event excluded"}
	default:
		return nil
	}
}

// SelectRelayAdvisory queries advisor within Comlink's strictly advisory boundary.
// On nil advisor, error, empty abstention, or a recommendation outside candidates,
// it fails safe by returning incumbent unchanged with advised=false.
func SelectRelayAdvisory(advisor RelayAdvisor, candidates []string, incumbent string) (string, bool) {
	if advisor == nil || len(candidates) == 0 {
		return incumbent, false
	}
	pick, err := advisor.AdviseRelay(slices.Clone(candidates), incumbent)
	if err != nil || pick == "" {
		return incumbent, false
	}
	if !slices.Contains(candidates, pick) {
		return incumbent, false
	}
	return pick, true
}
