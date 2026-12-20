package outcomepolicy

import "testing"

func TestOutcomeAndReconnectPolicies(t *testing.T) {
	if ok, err := IsOutcomeAccepted(DeliveryOutcomeSwitchAccepted, true); err != nil || !ok {
		t.Fatalf("SwitchAccepted matching call = (%v, %v)", ok, err)
	}
	if ok, _ := IsOutcomeAccepted(DeliveryOutcomeSwitchAccepted, false); ok {
		t.Fatal("mismatched call must be rejected")
	}
	if ok, _ := IsOutcomeAccepted(DeliveryOutcomeRefused, true); ok {
		t.Fatal("refused outcome must be rejected")
	}

	if ok, _ := IsLegacyAccepted(ActionKindActSay, true, false, false); !ok {
		t.Fatal("legacy say sent=true should be accepted")
	}
	if ok, _ := IsLegacyAccepted(ActionKindActSay, false, true, false); ok {
		t.Fatal("legacy say ok=true without sent must be rejected")
	}
	if ok, _ := IsLegacyAccepted(ActionKindActAnswer, false, true, false); !ok {
		t.Fatal("legacy answer ok=true should be accepted")
	}

	if ok, _ := ActionAllowedForEvent(ActionKindActAnswer, EventKindEvRing, false); !ok {
		t.Fatal("answer on ring should be allowed")
	}
	if ok, _ := ActionAllowedForEvent(ActionKindActAnswer, EventKindEvSay, false); ok {
		t.Fatal("answer on say must be denied")
	}
	if ok, _ := ActionAllowedForEvent(ActionKindActHangup, EventKindEvSay, true); ok {
		t.Fatal("hangup with text must be denied")
	}

	if act, _ := ClassifyReconnect(true, false, true, true); act != ReconnectActionStopCleanly {
		t.Fatalf("stopping reconnect = %v", act)
	}
	if act, _ := ClassifyReconnect(false, false, true, true); act != ReconnectActionFailExhausted {
		t.Fatalf("exhausted reconnect = %v", act)
	}
	if act, _ := ClassifyReconnect(false, true, true, true); act != ReconnectActionReconnectWithBackoff {
		t.Fatalf("connected then dropped reconnect = %v", act)
	}

	if d, _ := ClassifyReceive(ControlMsgKindCtrlProbe, false, false, false, false); d != ReceiveDecisionHandleProbe {
		t.Fatalf("probe receive = %v", d)
	}
	if d, _ := ClassifyReceive(ControlMsgKindCtrlCallback, false, false, true, false); d != ReceiveDecisionHandleCallback {
		t.Fatalf("callback receive = %v", d)
	}
	if d, _ := ClassifyReceive(ControlMsgKindCtrlMessage, false, false, false, true); d != ReceiveDecisionInvokeModel {
		t.Fatalf("message with model = %v", d)
	}
	if d, _ := ClassifyReceive(ControlMsgKindCtrlMessage, false, false, false, false); d != ReceiveDecisionReplyUnavailable {
		t.Fatalf("message without model = %v", d)
	}
	if d, _ := ClassifyReceive(ControlMsgKindCtrlMessage, false, true, false, true); d != ReceiveDecisionReplyUnavailable {
		t.Fatalf("test peer message must not invoke model: %v", d)
	}

	if p, _ := RuntimeProtocol(RuntimeKindRtAda); p != GateProtocolKindProtoAda {
		t.Fatalf("RtAda protocol = %v, want ProtoAda", p)
	}
	if ok, _ := RuntimeSupported(RuntimeKindRtAda); !ok {
		t.Fatal("RtAda should be supported")
	}
	if ok, _ := RuntimeSupported(RuntimeKindRtUnsupported); ok {
		t.Fatal("RtUnsupported must be false")
	}
}
