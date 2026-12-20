package main

import "testing"

func TestRespondPolicy(t *testing.T) {
	allowed := map[string]bool{"peer-1": true}

	// Disallowed peer produces no actions.
	acts, err := Respond(map[string]any{"type": "ring", "from": "stranger", "call": "c1"}, allowed)
	if err != nil || len(acts) != 0 {
		t.Fatalf("expected no action for stranger, got %+v err=%v", acts, err)
	}

	// Ring -> answer
	acts, err = Respond(map[string]any{"type": "ring", "from": "peer-1", "call": "c1"}, allowed)
	if err != nil || len(acts) != 1 || acts[0].Kind != "answer" {
		t.Fatalf("expected answer on ring, got %+v err=%v", acts, err)
	}

	// Say -> reply + hangup
	acts, err = Respond(map[string]any{"type": "say", "from": "peer-1", "call": "c1", "text": "hi"}, allowed)
	if err != nil || len(acts) != 2 || acts[0].Kind != "say" || acts[1].Kind != "hangup" {
		t.Fatalf("expected say+hangup, got %+v err=%v", acts, err)
	}

	// Answer -> greeting
	acts, err = Respond(map[string]any{"type": "answer", "from": "peer-1", "call": "c1"}, allowed)
	if err != nil || len(acts) != 1 || acts[0].Kind != "say" {
		t.Fatalf("expected greeting on answer, got %+v err=%v", acts, err)
	}

	// Closed -> no actions
	acts, err = Respond(map[string]any{"type": "closed", "from": "peer-1", "call": "c1"}, allowed)
	if err != nil || len(acts) != 0 {
		t.Fatalf("expected no actions on closed, got %+v err=%v", acts, err)
	}
}
