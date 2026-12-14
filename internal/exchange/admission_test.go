package exchange_test

import (
	"strings"
	"testing"

	"github.com/WillBeebe/nexum/v3/circuit"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Keep the refusal reason for admission assertions. The ordinary acceptance
// helper deliberately hides it because the protocol tests only need success.
func admissionSubmit(t *testing.T, r *acceptanceRig, a *acceptanceAgent, p circuit.Packet) string {
	t.Helper()
	result, err := a.session.CallTool(r.ctx, &mcp.CallToolParams{Name: p.Type, Arguments: map[string]any{"packet": p}})
	if err != nil {
		t.Fatal(err)
	}
	if !result.IsError {
		return ""
	}
	var reason strings.Builder
	for _, content := range result.Content {
		if text, ok := content.(*mcp.TextContent); ok {
			reason.WriteString(text.Text)
		}
	}
	return reason.String()
}

func admissionRefused(t *testing.T, r *acceptanceRig, a *acceptanceAgent, p circuit.Packet) {
	t.Helper()
	if reason := admissionSubmit(t, r, a, p); reason == "" {
		t.Fatal("invalid or replayed packet accepted")
	}
}

// These HTTP/OTP cases verify real protocol rejection and subsequent cleanup.
// Deterministic admission accounting lives in exchange/test/admission_test.exs;
// a correctness test must not require a loaded host to exceed a request rate.
func TestMCPAdmissionReplayRejectedThenHangup(t *testing.T) {
	r := acceptanceStart(t)
	r.register(t, r.a)
	r.register(t, r.b)
	s, ephemeral, _ := r.dial(t)
	s, key, _ := r.answer(t, s, ephemeral)
	p := acceptancePacket(r.a, s, "say")
	if err := circuit.Seal(key, []byte("ephemeral admission check"), &p, r.a.identity); err != nil {
		t.Fatal(err)
	}
	if err := r.submit(r.a, p, nil); err != nil {
		t.Fatal(err)
	}
	r.event(t, r.b, "say", s.ID)
	var err error
	s, err = circuit.Apply(s, p)
	if err != nil {
		t.Fatal(err)
	}
	admissionRefused(t, r, r.a, p)
	hangup := acceptancePacket(r.a, s, "hangup")
	hangup.Sign(r.a.identity)
	if reason := admissionSubmit(t, r, r.a, hangup); reason != "" {
		t.Fatalf("rejected replay prevented hangup: %s", reason)
	}
	r.event(t, r.b, "closed", s.ID)
}

func TestMCPAdmissionInvalidDialRejectedThenPeerRejects(t *testing.T) {
	r := acceptanceStart(t)
	r.register(t, r.a)
	r.register(t, r.b)
	key, err := circuit.Ephemeral()
	if err != nil {
		t.Fatal(err)
	}
	p := circuit.Packet{Kind: "comlink.circuit", Call: circuit.RandomID(), Epoch: circuit.SessionEpoch(r.a.session.ID()), From: r.a.credential.Number, To: r.b.credential.Number, Type: "dial", Seq: 1, Key: key.PublicKey().Bytes()}
	p.Sign(r.a.identity)
	p.Signature[0] ^= 1
	admissionRefused(t, r, r.a, p)
	// The healthy peer can still ring the caller after its invalid dial, and
	// that new incoming circuit can be explicitly rejected.
	r.a, r.b = r.b, r.a
	s, _, _ := r.dial(t)
	reject := acceptancePacket(r.b, s, "reject")
	reject.Sign(r.b.identity)
	if reason := admissionSubmit(t, r, r.b, reject); reason != "" {
		t.Fatalf("invalid dial prevented subsequent reject: %s", reason)
	}
	r.event(t, r.a, "closed", s.ID)
}

func TestMCPAdmissionInvalidTerminalPreservesPeerCleanup(t *testing.T) {
	r := acceptanceStart(t)
	r.register(t, r.a)
	r.register(t, r.b)
	s, ephemeral, _ := r.dial(t)
	s, _, _ = r.answer(t, s, ephemeral)
	bad := acceptancePacket(r.a, s, "hangup")
	bad.Sign(r.a.identity)
	bad.Signature[0] ^= 1
	admissionRefused(t, r, r.a, bad)
	hangup := acceptancePacket(r.b, s, "hangup")
	hangup.Sign(r.b.identity)
	if reason := admissionSubmit(t, r, r.b, hangup); reason != "" {
		t.Fatalf("invalid terminal packet prevented peer cleanup: %s", reason)
	}
	r.event(t, r.a, "closed", s.ID)
}

func TestMCPAdmissionRejectsInvalidPacketsFromBothCallParties(t *testing.T) {
	r := acceptanceStart(t)
	r.register(t, r.a)
	r.register(t, r.b)
	s, ephemeral, _ := r.dial(t)
	s, _, _ = r.answer(t, s, ephemeral)
	parties := []*acceptanceAgent{r.a, r.b}
	packets := make([]circuit.Packet, len(parties))
	for i, party := range parties {
		packets[i] = acceptancePacket(party, s, "say")
		packets[i].Body = make([]byte, 28)
		packets[i].Sign(party.identity)
		packets[i].Signature[0] ^= 1
	}
	for i, party := range parties {
		admissionRefused(t, r, party, packets[i])
	}
	hangup := acceptancePacket(r.a, s, "hangup")
	hangup.Sign(r.a.identity)
	if reason := admissionSubmit(t, r, r.a, hangup); reason != "" {
		t.Fatalf("invalid packets from both parties prevented hangup: %s", reason)
	}
	r.event(t, r.b, "closed", s.ID)
}

func TestMCPAdmissionOutsiderCannotAffectCall(t *testing.T) {
	r := acceptanceStart(t)
	r.register(t, r.a)
	r.register(t, r.b)
	c := r.agent(t, "c")
	r.register(t, c)
	s, ephemeral, _ := r.dial(t)
	s, key, _ := r.answer(t, s, ephemeral)
	foreign := acceptancePacket(c, s, "say")
	foreign.Body = make([]byte, 28)
	foreign.Sign(c.identity)
	if reason := admissionSubmit(t, r, c, foreign); !strings.Contains(reason, "not a circuit participant") {
		t.Fatalf("foreign sender reached the call process: %s", reason)
	}
	admissionRefused(t, r, c, foreign)
	p := acceptancePacket(r.a, s, "say")
	if err := circuit.Seal(key, []byte("still live"), &p, r.a.identity); err != nil {
		t.Fatal(err)
	}
	if reason := admissionSubmit(t, r, r.a, p); reason != "" {
		t.Fatalf("outsider prevented a participant's valid speech: %s", reason)
	}
	r.event(t, r.b, "say", s.ID)
}
