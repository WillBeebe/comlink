package actioncard

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/WillBeebe/nexum/v3/circuit"
)

func TestActionCardValidationAnd3500ByteCeiling(t *testing.T) {
	card := ActionCard{
		Schema:   ActionCardSchema,
		ID:       "esc-01",
		Kind:     "budget_escalation", // >4 escalation kinds supported
		SwarmID:  "swm-123",
		TaskName: "t10_bridge",
		GateID:   "gate-1",
		Title:    "Approve Wave 2 budget shift",
		Summary:  "Remaining budget < 15%.\nSelect an option.",
		Actions: []ActionOption{
			{ID: "approve", Label: "Approve", Style: "primary"},
			{ID: "deny", Label: "Deny", Style: "destructive"},
			{ID: "reply", Label: "Reply", Style: "default", RequiresText: true},
		},
		ExpiresAt: time.Now().UTC().Add(5 * time.Minute),
		Nonce:     "nonce-abc-123",
	}
	wire, err := card.MarshalWire()
	if err != nil {
		t.Fatalf("MarshalWire: %v", err)
	}
	if len(wire) > MaxActionCardBytes {
		t.Fatalf("wire %d > %d", len(wire), MaxActionCardBytes)
	}
	parsed, isCard, err := ParseActionCardWire(wire)
	if err != nil || !isCard || parsed.ID != card.ID || parsed.Kind != card.Kind || len(parsed.Actions) != 3 {
		t.Fatalf("ParseActionCardWire: card=%+v isCard=%v err=%v", parsed, isCard, err)
	}

	// Prefixed wire form is also accepted.
	parsed2, isCard2, err := ParseActionCardWire(ActionCardWirePrefix + wire)
	if err != nil || !isCard2 || parsed2.ID != card.ID {
		t.Fatalf("prefixed ParseActionCardWire: isCard=%v err=%v", isCard2, err)
	}

	// Normal speech is not treated as an ActionCard.
	if _, isCard, err := ParseActionCardWire("Hello from peer"); isCard || err != nil {
		t.Fatalf("ordinary speech classified as card: isCard=%v err=%v", isCard, err)
	}

	// Oversized card > 3500 B is rejected.
	big := card
	big.Summary = strings.Repeat("x", 3600)
	if _, err := big.MarshalWire(); err == nil {
		t.Fatal("accepted ActionCard exceeding 3500 B limit")
	}

	// Bidi override / control characters and duplicate action IDs are rejected.
	badTitle := card
	badTitle.Title = "Approve\u202ehidden"
	if err := badTitle.Validate(); err == nil {
		t.Fatal("accepted bidi override in title")
	}
	dup := card
	dup.Actions = append(dup.Actions, ActionOption{ID: "approve", Label: "Dup"})
	if err := dup.Validate(); err == nil {
		t.Fatal("accepted duplicate option id")
	}
}

func TestActionCardReplySignVerifyAndTamperRejection(t *testing.T) {
	owner, err := circuit.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	ownerPub, err := owner.Public()
	if err != nil {
		t.Fatal(err)
	}
	other, err := circuit.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	otherPub, err := other.Public()
	if err != nil {
		t.Fatal(err)
	}

	reply, err := SignActionCardReply(owner, ActionCardReply{
		CardID:       "esc-01",
		ActionID:     "approve",
		Text:         "Proceed with verified diff",
		Nonce:        "nonce-abc-123",
		SwarmID:      "swm-123",
		TaskName:     "t10_bridge",
		CallID:       strings.Repeat("a", 64),
		SignerNumber: strings.Repeat("0", 128),
	})
	if err != nil {
		t.Fatalf("SignActionCardReply: %v", err)
	}
	if err := VerifyActionCardReply(reply, ownerPub); err != nil {
		t.Fatalf("VerifyActionCardReply failed: %v", err)
	}

	// JSON round-trip preserves signature verification byte-for-byte.
	raw, err := reply.MarshalJSONBounded()
	if err != nil {
		t.Fatalf("MarshalJSONBounded: %v", err)
	}
	var roundTrip ActionCardReply
	if err := json.Unmarshal(raw, &roundTrip); err != nil {
		t.Fatal(err)
	}
	if err := VerifyActionCardReply(roundTrip, ownerPub); err != nil {
		t.Fatalf("VerifyActionCardReply after JSON round-trip: %v", err)
	}

	// Wrong expected owner key fails.
	if err := VerifyActionCardReply(roundTrip, otherPub); err == nil {
		t.Fatal("accepted reply from wrong owner key")
	}

	// Field mutations fail verification.
	for _, mutate := range []func(*ActionCardReply){
		func(r *ActionCardReply) { r.ActionID = "deny" },
		func(r *ActionCardReply) { r.CardID = "esc-02" },
		func(r *ActionCardReply) { r.Nonce = "other" },
		func(r *ActionCardReply) { r.Text = "tampered" },
		func(r *ActionCardReply) { r.CallID = strings.Repeat("b", 64) },
		func(r *ActionCardReply) { r.Signature[0] ^= 0xff },
	} {
		copyReply := roundTrip
		copyReply.Signature = append([]byte(nil), roundTrip.Signature...)
		copyReply.OwnerPubKey = append([]byte(nil), roundTrip.OwnerPubKey...)
		mutate(&copyReply)
		if err := VerifyActionCardReply(copyReply, ownerPub); err == nil {
			t.Fatalf("tamper accepted: %+v", copyReply)
		}
	}

	// Oversized reply > 3500 B fails.
	if _, err := SignActionCardReply(owner, ActionCardReply{
		CardID:   "esc-01",
		ActionID: "reply",
		Text:     strings.Repeat("z", 3600),
		Nonce:    "n-1",
	}); err == nil {
		t.Fatal("signed oversized ActionCardReply > 3500 B")
	}
}
