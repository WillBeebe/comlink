package gatepolicy

import "testing"

func TestAdaAndProviderGateDecisions(t *testing.T) {
	// Ada GET /v1/models allowed as read-only with Bearer auth, regardless of budget.
	v, err := EvaluateGate(ProtocolAda, HttpMethodGet, RouteKindModelsRoute, AuthKindBearerAuth, SizeClassSizeZeroOrNegative, false, true)
	if err != nil || v != GateVerdictAllowReadOnly {
		t.Fatalf("Ada GET /v1/models = (%v, %v), want AllowReadOnly", v, err)
	}
	// Ada GET /v1/models denied without Bearer auth.
	v, err = EvaluateGate(ProtocolAda, HttpMethodGet, RouteKindModelsRoute, AuthKindMissingOrInvalidAuth, SizeClassSizeValid, true, false)
	if err != nil || v != GateVerdictDenyAuth {
		t.Fatalf("Ada GET /v1/models bad auth = (%v, %v), want DenyAuth", v, err)
	}
	// Ada GET /v1/chat/completions denied by route.
	v, err = EvaluateGate(ProtocolAda, HttpMethodGet, RouteKindChatCompletions, AuthKindBearerAuth, SizeClassSizeValid, true, false)
	if err != nil || v != GateVerdictDenyRoute {
		t.Fatalf("Ada GET /v1/chat/completions = (%v, %v), want DenyRoute", v, err)
	}
	// Non-Ada GET denied by method.
	v, err = EvaluateGate(ProtocolChat, HttpMethodGet, RouteKindModelsRoute, AuthKindBearerAuth, SizeClassSizeValid, true, false)
	if err != nil || v != GateVerdictDenyMethod {
		t.Fatalf("Chat GET /v1/models = (%v, %v), want DenyMethod", v, err)
	}

	// Ada POST routes: chat/completions, responses, fari/stream.
	for _, rt := range []RouteKind{RouteKindChatCompletions, RouteKindResponsesRoute, RouteKindFariStreamRoute} {
		v, err = EvaluateGate(ProtocolAda, HttpMethodPost, rt, AuthKindBearerAuth, SizeClassSizeValid, true, false)
		if err != nil || v != GateVerdictAllowInference {
			t.Fatalf("Ada POST route %v = (%v, %v), want AllowInference", rt, v, err)
		}
		v, err = EvaluateGate(ProtocolAda, HttpMethodPost, rt, AuthKindBearerAuth, SizeClassSizeValid, true, true)
		if err != nil || v != GateVerdictDenyBudget {
			t.Fatalf("Ada POST route %v exhausted = (%v, %v), want DenyBudget", rt, v, err)
		}
		v, err = EvaluateGate(ProtocolAda, HttpMethodPost, rt, AuthKindBearerAuth, SizeClassSizeValid, false, false)
		if err != nil || v != GateVerdictDenyModel {
			t.Fatalf("Ada POST route %v model mismatch = (%v, %v), want DenyModel", rt, v, err)
		}
		v, err = EvaluateGate(ProtocolAda, HttpMethodPost, rt, AuthKindBearerAuth, SizeClassSizeTooLarge, true, false)
		if err != nil || v != GateVerdictDenySize {
			t.Fatalf("Ada POST route %v oversize = (%v, %v), want DenySize", rt, v, err)
		}
		v, err = EvaluateGate(ProtocolAda, HttpMethodPost, rt, AuthKindAnthropicKeyAuth, SizeClassSizeValid, true, false)
		if err != nil || v != GateVerdictDenyAuth {
			t.Fatalf("Ada POST route %v x-api-key = (%v, %v), want DenyAuth", rt, v, err)
		}
	}

	// Anthropic supports both Bearer and x-api-key on /v1/messages and /v1/messages?beta=true.
	for _, rt := range []RouteKind{RouteKindMessagesRoute, RouteKindMessagesBetaRoute} {
		for _, auth := range []AuthKind{AuthKindBearerAuth, AuthKindAnthropicKeyAuth} {
			v, err = EvaluateGate(ProtocolAnthropic, HttpMethodPost, rt, auth, SizeClassSizeValid, true, false)
			if err != nil || v != GateVerdictAllowInference {
				t.Fatalf("Anthropic POST (%v, %v) = (%v, %v), want AllowInference", rt, auth, v, err)
			}
		}
	}

	// Upstream auth modes.
	um, err := SelectUpstreamAuth(ProtocolAda)
	if err != nil || um != UpstreamAuthModeUpstreamBearer {
		t.Fatalf("SelectUpstreamAuth(Ada) = (%v, %v)", um, err)
	}
	um, err = SelectUpstreamAuth(ProtocolAnthropic)
	if err != nil || um != UpstreamAuthModeUpstreamAnthropicKey {
		t.Fatalf("SelectUpstreamAuth(Anthropic) = (%v, %v)", um, err)
	}

	// Response formats.
	if f, _ := SelectResponseFormat(ProtocolAda, RouteKindModelsRoute); f != ResponseFormatJsonModels {
		t.Fatalf("Ada models format = %v", f)
	}
	if f, _ := SelectResponseFormat(ProtocolAda, RouteKindFariStreamRoute); f != ResponseFormatSseFariStream {
		t.Fatalf("Ada fari stream format = %v", f)
	}
	if f, _ := SelectResponseFormat(ProtocolAda, RouteKindResponsesRoute); f != ResponseFormatSseResponses {
		t.Fatalf("Ada responses format = %v", f)
	}
	if f, _ := SelectResponseFormat(ProtocolAda, RouteKindChatCompletions); f != ResponseFormatSseChat {
		t.Fatalf("Ada chat format = %v", f)
	}

	// Payload safety and provider URL policy.
	if s, _ := ClassifyResponseSafety(false, true, false); s != PayloadSafetyRejectResponseSize {
		t.Fatalf("oversize safety = %v", s)
	}
	if s, _ := ClassifyResponseSafety(true, true, true); s != PayloadSafetyRejectToolOrNonText {
		t.Fatalf("tool call safety = %v", s)
	}
	if s, _ := ClassifyResponseSafety(true, true, false); s != PayloadSafetySafeTextOnly {
		t.Fatalf("text-only safety = %v", s)
	}
	if ok, _ := ProviderUrlAllowed(UrlSchemeHttpsScheme, true, false, false); !ok {
		t.Fatal("https should be allowed")
	}
	if ok, _ := ProviderUrlAllowed(UrlSchemeLoopbackHttpScheme, true, false, false); !ok {
		t.Fatal("loopback http should be allowed")
	}
	if ok, _ := ProviderUrlAllowed(UrlSchemeUnsafeScheme, true, false, false); ok {
		t.Fatal("unsafe scheme should be denied")
	}
	if ok, _ := ProviderUrlAllowed(UrlSchemeHttpsScheme, true, true, false); ok {
		t.Fatal("credentials in URL should be denied")
	}
}
