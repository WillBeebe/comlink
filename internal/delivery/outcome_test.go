package delivery

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestClassifyAcceptedAndUnknown(t *testing.T) {
	expect := Bind("call-1", 3)
	raw, _ := json.Marshal(Accepted("call-1", 3))
	got := Classify(raw, nil, expect, 200)
	if got.Outcome != SwitchAccepted || got.Call != "call-1" || got.Seq != 3 || got.Reason != "" {
		t.Fatalf("accepted: %+v", got)
	}
	got = Classify(raw, nil, Bind("other", 3), 200)
	if got.Outcome != Unknown {
		t.Fatalf("mismatched call: %+v", got)
	}
	got = Classify(nil, context.Canceled, expect, 0)
	if got.Outcome != Unknown || got.Call != "call-1" {
		t.Fatalf("canceled: %+v", got)
	}
	got = Classify(nil, errors.New("injected admission refusal"), expect, 429)
	if got.Outcome != Refused {
		t.Fatalf("429: %+v", got)
	}
	got = Classify(nil, errors.New("timeout"), expect, 408)
	if got.Outcome != Unknown {
		t.Fatalf("408: %+v", got)
	}
	refused, _ := json.Marshal(Local(Refused, "call-1", 3, errors.New("busy")))
	got = Classify(refused, errors.New("busy"), expect, 200)
	if got.Outcome != Refused || got.Reason != "busy" {
		t.Fatalf("refused envelope: %+v", got)
	}
}

func TestBoundReasonStripsControlsAndLength(t *testing.T) {
	got := BoundReason(errors.New("line\nwith\x00controls " + strings.Repeat("x", 200)))
	if strings.ContainsAny(got, "\n\x00") || len([]rune(got)) > maxReasonRunes {
		t.Fatalf("unbounded reason: %q", got)
	}
	if From(Wrap(Local(NotSubmitted, "", 0, errors.New("busy")), errors.New("busy"))).Outcome != NotSubmitted {
		t.Fatal("wrap lost outcome")
	}
}
