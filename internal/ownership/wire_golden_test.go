package ownership

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"testing"
	"time"
)

func TestWireGoldenOwnerPermitDomain(t *testing.T) {
	const wantPrefix = "comlink/owner-permit/v1"
	const legacyPrefix = "github.com/WillBeebe/comlink/owner-permit/v1"

	seed := sha256.Sum256([]byte("comlink/wire-golden/owner-permit-issuer"))
	priv := ed25519.NewKeyFromSeed(seed[:])
	pub := priv.Public().(ed25519.PublicKey)

	permit := Permit{
		Owner:      "owner-1",
		Number:     string(bytes.Repeat([]byte{'a'}, 128)),
		Generation: 1,
		Route:      Route{Partition: "00", Owner: "delivery-1", Epoch: 2},
		PacketHash: string(bytes.Repeat([]byte{'0'}, 64)),
		Caller:     string(bytes.Repeat([]byte{'a'}, 128)),
		Callee:     string(bytes.Repeat([]byte{'b'}, 128)),
		MaxCalls:   4,
		ExpiresAt:  time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC),
	}

	gotWire := permit.wire()
	if !bytes.HasPrefix(gotWire, []byte(wantPrefix+"\x00")) {
		t.Fatalf("Permit.wire() = %q, want prefix %q", gotWire, wantPrefix+"\x00")
	}
	if bytes.HasPrefix(gotWire, []byte(legacyPrefix+"\x00")) {
		t.Fatalf("Permit.wire() unexpectedly used legacy prefix %q", legacyPrefix)
	}

	rawJSON, err := json.Marshal(permit)
	if err != nil {
		t.Fatalf("json.Marshal(permit): %v", err)
	}
	wantWire := append([]byte(wantPrefix+"\x00"), rawJSON...)
	if !bytes.Equal(gotWire, wantWire) {
		t.Fatalf("Permit.wire() mismatch:\n got: %q\nwant: %q", gotWire, wantWire)
	}

	permit.Sign(priv)
	if !ed25519.Verify(pub, wantWire, permit.Signature) {
		t.Fatal("Permit.Sign signature did not verify under canonical comlink/owner-permit/v1 domain")
	}
	legacyWire := append([]byte(legacyPrefix+"\x00"), rawJSON...)
	if ed25519.Verify(pub, legacyWire, permit.Signature) {
		t.Fatal("Permit.Sign signature unexpectedly verified under legacy domain")
	}
}
