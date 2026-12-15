package handset_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/WillBeebe/comlink/internal/agreement"
	"github.com/WillBeebe/comlink/internal/delivery"
	"github.com/WillBeebe/comlink/internal/handset"
	"github.com/WillBeebe/comlink/internal/nexumtools"
)

func TestReceiveSpeechStaysSpeechAndAgreementHasEmptyText(t *testing.T) {
	r := handset.NewTestReceiveRig(t, true)
	profile := filepath.Join(t.TempDir(), "handset.json")
	sess, err := agreement.Open(profile, r.Callee.Config.Identity, r.Callee.Config.Credential.Number)
	if err != nil {
		t.Fatal(err)
	}
	nexumtools.AttachSession(r.Callee, sess)
	callerSess, err := agreement.Open(filepath.Join(t.TempDir(), "caller.json"), r.Caller.Config.Identity, r.Caller.Config.Credential.Number)
	if err != nil {
		t.Fatal(err)
	}
	_, raw, err := callerSess.OpenAgreement(r.Callee.Config.Credential.Owner, "return evidence", "a recorded result", "research/reproducibility", "speech-isolation")
	if err != nil {
		t.Fatal(err)
	}

	say := func(kind string, text []byte) handset.Event {
		t.Helper()
		packet, err := r.Caller.SealNextForTest(r.CallID, kind, text)
		if err != nil {
			t.Fatal(err)
		}
		r.Callee.ReceiveForTest(handset.Event{Type: kind, Packet: packet, Text: "relay must not supply this"})
		evs := r.CalleeEvents()
		return evs[len(evs)-1]
	}
	got := say("say", []byte("hello from the peer"))
	if got.Type != "say" || got.Text != "hello from the peer" {
		t.Fatalf("speech changed: type %s text %q", got.Type, got.Text)
	}
	got = say("agree", raw)
	if got.Type != "agreement" || got.Text != "" {
		t.Fatalf("agreement leaked into speech: type %s text %q", got.Type, got.Text)
	}
	if _, _, err := sess.View(protocolID(t, raw)); err != nil {
		t.Fatal(err)
	}
	// Legacy "say" carrying a signed agreement envelope also routes to the
	// agreement handler without leaking into speech text.
	_, rawLegacy, err := callerSess.OpenAgreement(r.Callee.Config.Credential.Owner, "legacy", "ok", "research/legacy", "speech-legacy")
	if err != nil {
		t.Fatal(err)
	}
	got = say("say", rawLegacy)
	if got.Type != "agreement" || got.Text != "" {
		t.Fatalf("legacy say agreement leaked: type %s text %q", got.Type, got.Text)
	}
	if _, _, err := sess.View(protocolID(t, rawLegacy)); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(profile + ".outbox")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		body, err := os.ReadFile(filepath.Join(profile+".outbox", entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(body, []byte("hello from the peer")) {
			t.Fatal("speech was written to the outbox")
		}
	}
	if r.Callee.CallCountForTest() == 0 {
		t.Fatal("agreement packet closed the call")
	}
}

func TestAgreementReconcileResendsStoredBytesAfterUnknown(t *testing.T) {
	r := handset.NewTestReceiveRig(t, true)
	var said []string
	r.Caller.SetPacketSubmitForTest(func(_ context.Context, call, action, text string) (delivery.Envelope, error) {
		if action != "agree" {
			t.Fatalf("agreement used %s", action)
		}
		said = append(said, text)
		if len(said) < 3 {
			env := delivery.Local(delivery.Unknown, call, uint64(len(said)), context.DeadlineExceeded)
			return env, delivery.Wrap(env, context.DeadlineExceeded)
		}
		return delivery.Accepted(call, uint64(len(said))), nil
	})
	profile := filepath.Join(t.TempDir(), "handset.json")
	sess, err := agreement.Open(profile, r.Caller.Config.Identity, r.Caller.Config.Credential.Number)
	if err != nil {
		t.Fatal(err)
	}
	nexumtools.AttachSession(r.Caller, sess)
	peer, dest, err := r.Caller.AcceptedPeer(r.CallID)
	if err != nil {
		t.Fatal(err)
	}
	_, raw, err := sess.OpenAgreement(peer, "return evidence", "a recorded result", "research/reproducibility", "lost-packet")
	if err != nil {
		t.Fatal(err)
	}
	if env, err := r.Caller.SendData(context.Background(), r.CallID, raw); env.Outcome != delivery.Unknown {
		t.Fatalf("open delivery %s err %v", env.Outcome, err)
	}
	resp, signed, send, err := sess.Apply(agreement.ApplyInput{ProtocolID: protocolID(t, raw), Request: "a-admit", Action: "admit", Destination: dest})
	if err != nil || !send {
		t.Fatalf("apply %+v send %v err %v", resp, send, err)
	}
	if env, err := r.Caller.SendData(context.Background(), r.CallID, signed); env.Outcome != delivery.Unknown {
		t.Fatalf("lost response was %s err %v", env.Outcome, err)
	}
	again, againRaw, err := sess.Reconcile("a-admit", true)
	if err != nil || again.ReceiptHead != resp.ReceiptHead {
		t.Fatalf("reconcile %+v err %v", again, err)
	}
	env, err := r.Caller.SendData(context.Background(), r.CallID, againRaw)
	if err != nil || env.Outcome != delivery.SwitchAccepted {
		t.Fatalf("reconcile delivery %s err %v", env.Outcome, err)
	}
	if said[2] != said[1] {
		t.Fatal("reconcile minted a new command instead of resending the stored bytes")
	}
	if said[0] == said[1] {
		t.Fatal("admit reused the open envelope")
	}
}

func protocolID(t *testing.T, raw []byte) string {
	t.Helper()
	const prefix = "comlink-agreement-v1\n"
	var env struct {
		ProtocolID string `json:"protocol_id"`
	}
	if err := json.Unmarshal(raw[len(prefix):], &env); err != nil || env.ProtocolID == "" {
		t.Fatalf("envelope id: %v", err)
	}
	return env.ProtocolID
}
