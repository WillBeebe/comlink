package adapter

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
)

// Compile-time exact struct-shape and interface guards for RelayHealthMeta and RelayAdvisor.
var (
	_ = struct {
		RelayID        string `json:"relay_id"`
		Outcome        string `json:"outcome"`
		Acked          bool   `json:"acked"`
		LatencyMS      uint16 `json:"latency_ms"`
		ZeroTranscript bool   `json:"zero_transcript"`
	}(RelayHealthMeta{})

	_ RelayAdvisor = stubRelayAdvisor{}
)

type stubRelayAdvisor struct {
	pick string
	err  error
}

func (s stubRelayAdvisor) AdviseRelay(_ []string, _ string) (string, error) {
	return s.pick, s.err
}

func TestRelayHealthMetaZeroTranscriptReflectionGuard(t *testing.T) {
	forbidden := []string{
		"transcript", "speech", "payload", "ciphertext", "plaintext",
		"body", "text", "prompt", "message", "utterance", "content",
		"secret", "reason", "sender", "call", "peer_name", "conversation",
	}

	rt := reflect.TypeOf(RelayHealthMeta{})
	if rt.NumField() != 5 {
		t.Fatalf("RelayHealthMeta field count = %d, want 5 metadata-only fields", rt.NumField())
	}
	for i := range rt.NumField() {
		f := rt.Field(i)
		nameLower := strings.ToLower(f.Name)
		jsonTag := strings.ToLower(strings.Split(f.Tag.Get("json"), ",")[0])
		if f.Name == "ZeroTranscript" {
			if f.Type.Kind() != reflect.Bool || jsonTag != "zero_transcript" {
				t.Fatalf("ZeroTranscript must remain a bool attestation flag, got %s (json:%q)", f.Type, jsonTag)
			}
			continue
		}
		for _, bad := range forbidden {
			if strings.Contains(nameLower, bad) || strings.Contains(jsonTag, bad) {
				t.Fatalf("RelayHealthMeta field %q (json:%q) matches forbidden token %q", f.Name, jsonTag, bad)
			}
		}
		switch f.Type.Kind() {
		case reflect.String, reflect.Bool, reflect.Uint16:
		default:
			t.Fatalf("RelayHealthMeta field %q has non-primitive kind %s", f.Name, f.Type.Kind())
		}
	}
}

func TestExtractHealthMetaNormalAndMetadataStripping(t *testing.T) {
	secretCall := strings.Repeat("a", 64)
	secretReason := "peer transcript leaked reason should never survive"
	env := DeliveryEnvelope{
		Outcome: "switch_accepted",
		Call:    secretCall,
		Seq:     7,
		Reason:  secretReason,
	}

	meta, err := ExtractHealthMeta("relay-us-1", env, 24)
	if err != nil {
		t.Fatalf("ExtractHealthMeta: %v", err)
	}
	if meta.RelayID != "relay-us-1" || meta.Outcome != "switch_accepted" || !meta.Acked || meta.LatencyMS != 24 || !meta.ZeroTranscript {
		t.Fatalf("unexpected meta: %+v", meta)
	}

	raw, err := json.Marshal(meta)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	if strings.Contains(string(raw), secretCall) || strings.Contains(string(raw), secretReason) {
		t.Fatalf("ExtractHealthMeta leaked call/reason into serialized telemetry: %s", raw)
	}

	nonAccepted := []string{"not_submitted", "refused", "unknown", "call_closed"}
	for _, out := range nonAccepted {
		m, err := ExtractHealthMeta("relay-eu-1", DeliveryEnvelope{Outcome: out, Reason: "opaque"}, 50)
		if err != nil {
			t.Fatalf("ExtractHealthMeta(%q): %v", out, err)
		}
		if m.Acked || !m.ZeroTranscript || m.Outcome != out {
			t.Fatalf("unexpected non-accepted meta for %q: %+v", out, m)
		}
	}
}

func TestExtractHealthMetaErrorsReturnComlinkError(t *testing.T) {
	cases := []struct {
		name    string
		relayID string
		outcome string
	}{
		{"empty relay", "", "switch_accepted"},
		{"spaces in relay", "relay bad", "switch_accepted"},
		{"uppercase relay", "RelayA", "switch_accepted"},
		{"invalid outcome", "relay-1", "arbitrary_speech"},
		{"empty outcome", "relay-1", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ExtractHealthMeta(tc.relayID, DeliveryEnvelope{Outcome: tc.outcome}, 10)
			if err == nil {
				t.Fatal("expected *ComlinkError, got nil")
			}
			var ce *ComlinkError
			if !errors.As(err, &ce) {
				t.Fatalf("expected *ComlinkError, got %T: %v", err, err)
			}
		})
	}
}

func TestGuardZeroTranscript(t *testing.T) {
	allowed := []Event{
		{Type: "closed", Call: "c1", Text: ""},
		{Type: "hangup", Call: "c1", Text: ""},
		{Type: "reject", Call: "c1", Text: ""},
		{Type: "disconnected", Call: "c1", Text: ""},
	}
	for _, ev := range allowed {
		if err := GuardZeroTranscript(ev); err != nil {
			t.Fatalf("GuardZeroTranscript(%+v) unexpectedly failed: %v", ev, err)
		}
	}

	blocked := []Event{
		{Type: "say", Call: "c1", Sender: "peer", Text: "hello world"},
		{Type: "ring", Call: "c1", Text: "smuggled prompt"},
		{Type: "closed", Call: "c1", Text: " "},
		{Type: "say", Call: "c1", Text: ""},
		{Type: "agreement", Call: "c1", Text: ""},
	}
	for _, ev := range blocked {
		err := GuardZeroTranscript(ev)
		if err == nil {
			t.Fatalf("GuardZeroTranscript(%+v) must fail closed", ev)
		}
		var ce *ComlinkError
		if !errors.As(err, &ce) {
			t.Fatalf("expected *ComlinkError, got %T: %v", err, err)
		}
	}
}

func TestSelectRelayAdvisoryFailSafeAndShortlist(t *testing.T) {
	candidates := []string{"relay-a", "relay-b"}

	if got, ok := SelectRelayAdvisory(nil, candidates, "relay-a"); got != "relay-a" || ok {
		t.Fatalf("nil advisor = (%q, %v), want (relay-a, false)", got, ok)
	}
	if got, ok := SelectRelayAdvisory(stubRelayAdvisor{err: errors.New("tampered")}, candidates, "relay-a"); got != "relay-a" || ok {
		t.Fatalf("error advisor = (%q, %v), want (relay-a, false)", got, ok)
	}
	if got, ok := SelectRelayAdvisory(stubRelayAdvisor{pick: ""}, candidates, "relay-a"); got != "relay-a" || ok {
		t.Fatalf("abstain advisor = (%q, %v), want (relay-a, false)", got, ok)
	}
	if got, ok := SelectRelayAdvisory(stubRelayAdvisor{pick: "relay-unlisted"}, candidates, "relay-a"); got != "relay-a" || ok {
		t.Fatalf("out-of-shortlist advisor = (%q, %v), want (relay-a, false)", got, ok)
	}
	if got, ok := SelectRelayAdvisory(stubRelayAdvisor{pick: "relay-b"}, candidates, "relay-a"); got != "relay-b" || !ok {
		t.Fatalf("valid shortlist pick = (%q, %v), want (relay-b, true)", got, ok)
	}
}
