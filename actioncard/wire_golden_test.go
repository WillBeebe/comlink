package actioncard

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/WillBeebe/nexum/v3/circuit"
)

func TestWireGoldenActionCardSigningDomain(t *testing.T) {
	checks := []struct {
		name string
		got  string
		want string
	}{
		{"ActionCardReplySignDomain", ActionCardReplySignDomain, "comlink/action-card-reply/v1"},
		{"ActionCardWirePrefix", ActionCardWirePrefix, "comlink-action-card-v1\n"},
		{"ActionCardReplyWirePrefix", ActionCardReplyWirePrefix, "comlink-action-card-reply-v1\n"},
		{"ActionCardSchema", ActionCardSchema, "comlink.action_card/v1"},
		{"ActionCardReplySchema", ActionCardReplySchema, "comlink.action_card_reply/v1"},
	}
	for _, tc := range checks {
		if tc.got != tc.want {
			t.Errorf("%s = %q, want %q", tc.name, tc.got, tc.want)
		}
	}

	signSeed := sha256.Sum256([]byte("comlink/wire-golden/actioncard/signing"))
	encSeed := sha256.Sum256([]byte("comlink/wire-golden/actioncard/encryption"))
	encKey, err := ecdh.X25519().NewPrivateKey(encSeed[:])
	if err != nil {
		t.Fatal(err)
	}
	id := circuit.Identity{
		Signing:    ed25519.NewKeyFromSeed(signSeed[:]),
		Encryption: encKey.Bytes(),
	}
	pub, err := id.Public()
	if err != nil {
		t.Fatal(err)
	}

	reply, err := SignActionCardReply(id, ActionCardReply{
		CardID:   "card-1",
		ActionID: "yes",
		Nonce:    "nonce-1",
		SignedAt: time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(reply.signingBytes(), []byte("comlink/action-card-reply/v1\x00")) {
		t.Fatalf("ActionCardReply.signingBytes() prefix = %q", reply.signingBytes()[:min(len(reply.signingBytes()), 40)])
	}
	if !ed25519.Verify(pub.Signing, reply.signingBytes(), reply.Signature) {
		t.Fatal("ActionCardReply signature failed verification")
	}
	replyJSON, err := reply.MarshalJSONBounded()
	if err != nil {
		t.Fatal(err)
	}
	if parsed, isReply, err := ParseActionCardReplyWire("comlink-action-card-reply-v1\n" + string(replyJSON)); err != nil || !isReply || parsed.CardID != reply.CardID {
		t.Fatalf("ParseActionCardReplyWire: isReply=%v err=%v", isReply, err)
	}
}
