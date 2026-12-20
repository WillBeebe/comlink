package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"testing"
)

func TestSourceSHA256MatchesFariSource(t *testing.T) {
	raw, err := os.ReadFile("policy.fari")
	if err != nil {
		t.Fatalf("read policy.fari: %v", err)
	}
	sum := sha256.Sum256(raw)
	if got := hex.EncodeToString(sum[:]); got != SourceSHA256 {
		t.Fatalf("policy_fari.go out of sync with policy.fari: got %s want %s", got, SourceSHA256)
	}
}

func TestHandsetAndCallbackPolicies(t *testing.T) {
	if act, err := EvaluateNotification(NotificationMethodMethodPingWithId); err != nil || act != NotificationActionReplyPing {
		t.Fatalf("expected ReplyPing, got %v err=%v", act, err)
	}
	if act, err := EvaluateNotification(NotificationMethodMethodComlinkEvent); err != nil || act != NotificationActionRecordEvent {
		t.Fatalf("expected RecordEvent, got %v err=%v", act, err)
	}
	if act, err := EvaluateNotification(NotificationMethodMethodOther); err != nil || act != NotificationActionRejectNotification {
		t.Fatalf("expected RejectNotification, got %v err=%v", act, err)
	}

	if ev, err := EvaluateEventFrame(true, true, true); err != nil || ev != EventVerdictEventAccept {
		t.Fatalf("expected EventAccept, got %v err=%v", ev, err)
	}
	if ev, err := EvaluateEventFrame(true, false, true); err != nil || ev != EventVerdictEventReject {
		t.Fatalf("expected EventReject on seq mismatch, got %v err=%v", ev, err)
	}

	if tv, err := EvaluateToolSet(true, false, true); err != nil || tv != ToolSetVerdictToolSetReject {
		t.Fatalf("expected ToolSetReject when exact required, got %v err=%v", tv, err)
	}
	if tv, err := EvaluateToolSet(true, false, false); err != nil || tv != ToolSetVerdictToolSetAccept {
		t.Fatalf("expected ToolSetAccept when optional allowed, got %v err=%v", tv, err)
	}

	if plan, err := EvaluateCallbackAction(CallEventKindCallEventRing, true); err != nil || plan != CallbackPlanPlanAnswer {
		t.Fatalf("expected PlanAnswer, got %v err=%v", plan, err)
	}
	if plan, err := EvaluateCallbackAction(CallEventKindCallEventSay, true); err != nil || plan != CallbackPlanPlanReplyAndHangup {
		t.Fatalf("expected PlanReplyAndHangup, got %v err=%v", plan, err)
	}
	if plan, err := EvaluateCallbackAction(CallEventKindCallEventRing, false); err != nil || plan != CallbackPlanPlanNone {
		t.Fatalf("expected PlanNone for disallowed peer, got %v err=%v", plan, err)
	}
}

func TestEndpointCleanupAndCollaborationPolicies(t *testing.T) {
	if v, err := EvaluateEndpoint(EndpointSchemeSchemeHTTPS, false, true, false, false, true); err != nil || v.Tag() != EndpointVerdictTagEndpointAccept {
		t.Fatalf("expected HTTPS /mcp accepted, got %+v err=%v", v, err)
	}
	if v, err := EvaluateEndpoint(EndpointSchemeSchemeHTTP, true, true, false, false, true); err != nil || v.Tag() != EndpointVerdictTagEndpointAccept {
		t.Fatalf("expected loopback HTTP /mcp accepted, got %+v err=%v", v, err)
	}
	if v, err := EvaluateEndpoint(EndpointSchemeSchemeHTTP, false, true, false, false, true); err != nil || v.Tag() != EndpointVerdictTagEndpointReject {
		t.Fatalf("expected non-loopback HTTP rejected, got %+v err=%v", v, err)
	}
	if v, err := EvaluateCleanup(true, false); err != nil || v != CleanupVerdictCleanupRemoveTemp {
		t.Fatalf("expected CleanupRemoveTemp, got %v err=%v", v, err)
	}
	if v, err := EvaluateCleanup(false, false); err != nil || v != CleanupVerdictCleanupPreserveForReview {
		t.Fatalf("expected CleanupPreserveForReview, got %v err=%v", v, err)
	}

	if sv, err := EvaluateNexumSource(true, false); err != nil || sv.Tag() != SourceVerdictTagSourceClean {
		t.Fatalf("expected SourceClean, got %+v err=%v", sv, err)
	}
	if sv, err := EvaluateNexumSource(true, true); err != nil || sv.Tag() != SourceVerdictTagSourceReject {
		t.Fatalf("expected SourceReject on replace, got %+v err=%v", sv, err)
	}
	if rv, err := EvaluateExampleReport(CollaborationExampleExWorkBounty, true, false); err != nil || rv.Tag() != ReportVerdictTagReportReject {
		t.Fatalf("expected ReportReject when work-bounty not accepted, got %+v err=%v", rv, err)
	}
	if rv, err := EvaluateExampleReport(CollaborationExampleExDelegation, true, false); err != nil || rv.Tag() != ReportVerdictTagReportPass {
		t.Fatalf("expected ReportPass for delegation, got %+v err=%v", rv, err)
	}
}
