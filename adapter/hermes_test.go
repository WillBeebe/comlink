package adapter

import (
	"context"
	"slices"
	"testing"
)

func TestHermesParseActions(t *testing.T) {
	got, err := ParseActions(`[{"name":"say","text":"hello"},{"name":"hangup"}]`, "say")
	want := []Action{{Name: "say", Text: "hello"}, {Name: "hangup"}}
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("ParseActions = (%+v, %v), want %+v", got, err, want)
	}
	badInputs := []string{
		`{"name":"say"}`,
		`[{"name":"shell","text":"bad"}]`,
		`[{"name":"answer"}]`,
		`[{"name":"hangup"},{"name":"say"}]`,
		`[{"name":"say","path":"x"}]`,
	}
	for _, raw := range badInputs {
		if _, err := ParseActions(raw, "say"); err == nil {
			t.Fatalf("ParseActions(%s) must fail", raw)
		}
	}
}

func TestHermesRingAndBudget(t *testing.T) {
	bridge := NewHermesBridgeUnchecked(HermesConfig{MaxRequests: 1})
	actions, err := bridge.Handle(context.Background(), Event{Type: "ring"}, nil)
	if err != nil || !slices.Equal(actions, []Action{{Name: "answer"}}) {
		t.Fatalf("ring actions = (%+v, %v)", actions, err)
	}
	if bridge.Remaining() != 1 {
		t.Fatalf("ring must not spend budget: remaining = %d", bridge.Remaining())
	}
	bridge.SetRemaining(0)
	actions, err = bridge.Handle(context.Background(), Event{Type: "say"}, nil)
	if err != nil || !slices.Equal(actions, []Action{{Name: "hangup"}}) {
		t.Fatalf("exhausted budget actions = (%+v, %v)", actions, err)
	}
}
