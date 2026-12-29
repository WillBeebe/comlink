package endpoint

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/WillBeebe/comlink/actioncard"
	"github.com/WillBeebe/comlink/admission"
	"github.com/WillBeebe/comlink/delivery"
	"github.com/WillBeebe/comlink/introduction"
	"github.com/WillBeebe/nexum/v3/circuit"
)

func deterministicCircuitIdentity(t *testing.T, label string) (circuit.Identity, circuit.Public) {
	t.Helper()
	signSeed := sha256.Sum256([]byte(label + "/signing"))
	encSeed := sha256.Sum256([]byte(label + "/encryption"))
	encKey, err := ecdh.X25519().NewPrivateKey(encSeed[:])
	if err != nil {
		t.Fatalf("NewPrivateKey(%s): %v", label, err)
	}
	id := circuit.Identity{
		Signing:    ed25519.NewKeyFromSeed(signSeed[:]),
		Encryption: encKey.Bytes(),
	}
	pub, err := id.Public()
	if err != nil {
		t.Fatalf("Public(%s): %v", label, err)
	}
	return id, pub
}

func TestWireGoldenDomainPrefixesAndActionCards(t *testing.T) {
	// 1. Exported canonical domain prefixes & action-card / chunk wire prefixes.
	//    (The agreement session wire constants live in internal/nexumtools/session_golden_test.go;
	//    the unexported comlink/action-card-reply/v1 signingBytes check lives in actioncard/wire_golden_test.go;
	//    the unexported comlink/owner-permit/v1 prefix lives in internal/ownership/wire_golden_test.go.)
	checks := []struct {
		name string
		got  string
		want string
	}{
		{"admission.DomainPrefix", admission.DomainPrefix, "comlink/admission/v1/"},
		{"handset.AdmissionDomainPrefix", AdmissionDomainPrefix, "comlink/admission/v1/"},
		{"introduction.DomainPrefix", introduction.DomainPrefix, "comlink/introduction/v1"},
		{"handset.IntroductionDomainPrefix", IntroductionDomainPrefix, "comlink/introduction/v1"},
		{"ActionCardReplySignDomain", actioncard.ActionCardReplySignDomain, "comlink/action-card-reply/v1"},
		{"ActionCardWirePrefix", actioncard.ActionCardWirePrefix, "comlink-action-card-v1\n"},
		{"ActionCardReplyWirePrefix", actioncard.ActionCardReplyWirePrefix, "comlink-action-card-reply-v1\n"},
		{"ActionCardSchema", actioncard.ActionCardSchema, "comlink.action_card/v1"},
		{"ActionCardReplySchema", actioncard.ActionCardReplySchema, "comlink.action_card_reply/v1"},
		{"handset.ChunkMagic", ChunkMagic, "comlink-agree-chunk-v1\n"},
		{"EventCapability", EventCapability, "comlink.fyi/events"},
		{"EventNotification", EventNotification, "notifications/comlink.fyi/event"},
		{"delivery.Capability", delivery.Capability, "comlink.fyi/outcomes"},
	}
	for _, tc := range checks {
		if tc.got != tc.want {
			t.Errorf("%s = %q, want %q", tc.name, tc.got, tc.want)
		}
	}
	if EventVersion != 1 || delivery.Version != 1 {
		t.Errorf("versions = (%d, %d), want (1, 1)", EventVersion, delivery.Version)
	}

	// Verify admission.Wire prepends "comlink/admission/v1/<domain>\x00".
	if got := admission.Wire("challenge", map[string]string{"id": "1"}); !bytes.HasPrefix(got, []byte("comlink/admission/v1/challenge\x00")) {
		t.Fatalf("admission.Wire prefix = %q, want comlink/admission/v1/challenge\\x00", got)
	}

	// Verify introduction.Sign signs "comlink/introduction/v1\x00" + canonical JSON.
	id, pub := deterministicCircuitIdentity(t, "comlink/wire-golden/handset")
	num := "mother00" + strings.Repeat("a", 120)
	prof := introduction.Profile{Name: "Alice", Bio: "Wire golden"}
	signedIntro, err := introduction.Sign(id, num, "sess-1", prof)
	if err != nil {
		t.Fatalf("introduction.Sign: %v", err)
	}
	introBody, err := json.Marshal(struct {
		Number  string               `json:"number"`
		Session string               `json:"session"`
		Profile introduction.Profile `json:"profile"`
	}{num, "sess-1", prof})
	if err != nil {
		t.Fatal(err)
	}
	wantIntroWire := append([]byte("comlink/introduction/v1\x00"), introBody...)
	if !ed25519.Verify(pub.Signing, wantIntroWire, signedIntro.Signature) {
		t.Fatal("introduction.Sign did not verify under canonical comlink/introduction/v1 domain")
	}
	if ed25519.Verify(pub.Signing, append([]byte("github.com/WillBeebe/comlink/introduction/v1\x00"), introBody...), signedIntro.Signature) {
		t.Fatal("introduction.Sign unexpectedly verified under legacy domain")
	}

	// Verify ActionCard and ActionCardReply wire prefixes and round-trips.
	card := actioncard.ActionCard{
		Schema:  actioncard.ActionCardSchema,
		ID:      "card-1",
		Kind:    "approval",
		Title:   "Approve deploy",
		Summary: "Check wire prefix",
		Actions: []actioncard.ActionOption{{ID: "yes", Label: "Yes", Style: "primary"}},
		Nonce:   "nonce-1",
	}
	cardWire, err := card.MarshalWire()
	if err != nil {
		t.Fatal(err)
	}
	if parsed, isCard, err := actioncard.ParseActionCardWire("comlink-action-card-v1\n" + cardWire); err != nil || !isCard || parsed.ID != card.ID {
		t.Fatalf("ParseActionCardWire: isCard=%v err=%v parsed=%+v", isCard, err, parsed)
	}
	reply, err := actioncard.SignActionCardReply(id, actioncard.ActionCardReply{
		CardID:   "card-1",
		ActionID: "yes",
		Nonce:    "nonce-1",
		SignedAt: time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := actioncard.VerifyActionCardReply(reply, pub); err != nil {
		t.Fatal("ActionCardReply signature failed verification:", err)
	}
	replyJSON, err := reply.MarshalJSONBounded()
	if err != nil {
		t.Fatal(err)
	}
	if parsed, isReply, err := actioncard.ParseActionCardReplyWire("comlink-action-card-reply-v1\n" + string(replyJSON)); err != nil || !isReply || parsed.CardID != reply.CardID {
		t.Fatalf("ParseActionCardReplyWire: isReply=%v err=%v", isReply, err)
	}
	rig := newReceiveRig(t)
	if err := rig.caller.Act(context.Background(), rig.state.ID, "unknown-packet-type", ""); err == nil {
		t.Fatal("Phone.Act unexpectedly accepted unknown packet type")
	}
}

type tapConn struct {
	net.Conn
	mu    sync.Mutex
	lines []string
}

func (c *tapConn) Write(p []byte) (int, error) {
	sc := bufio.NewScanner(bytes.NewReader(p))
	c.mu.Lock()
	for sc.Scan() {
		c.lines = append(c.lines, sc.Text())
	}
	c.mu.Unlock()
	return c.Conn.Write(p)
}

func TestWireGoldenLocalEpochDomain(t *testing.T) {
	// Exercise Phone.handshake directly to pin the unexported "comlink/local/v1/"
	// prefix in handset/local.go.
	mother, mpub := deterministicCircuitIdentity(t, "comlink/wire-golden/mother")
	roots := map[string]string{"mother00": base64.StdEncoding.EncodeToString(mpub.Signing)}

	aID, aPub := deterministicCircuitIdentity(t, "comlink/wire-golden/local-a")
	bID, bPub := deterministicCircuitIdentity(t, "comlink/wire-golden/local-b")
	aNum := "mother00" + strings.Repeat("a", 120)
	bNum := "mother00" + strings.Repeat("b", 120)
	aCred, err := circuit.Mint(mother, aNum, aPub)
	if err != nil {
		t.Fatal(err)
	}
	bCred, err := circuit.Mint(mother, bNum, bPub)
	if err != nil {
		t.Fatal(err)
	}

	pa := &Phone{
		Config: Config{Identity: aID, Credential: aCred, Roots: roots},
		local:  &localService{peers: map[string]bool{bNum: true}},
	}
	pb := &Phone{
		Config: Config{Identity: bID, Credential: bCred, Roots: roots},
		local:  &localService{peers: map[string]bool{aNum: true}},
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	acceptCh := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		acceptCh <- c
	}()
	rawA, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	rawB := <-acceptCh
	if rawB == nil {
		rawA.Close()
		t.Fatal("accept returned nil")
	}
	tapA := &tapConn{Conn: rawA}
	tapB := &tapConn{Conn: rawB}
	defer tapA.Close()
	defer tapB.Close()

	type hsRes struct {
		link *localLink
		err  error
	}
	chB := make(chan hsRes, 1)
	go func() {
		l, e := pb.handshake(tapB, "")
		chB <- hsRes{l, e}
	}()
	linkA, errA := pa.handshake(tapA, bNum)
	resB := <-chB
	if errA != nil || resB.err != nil {
		t.Fatalf("handshake failed: a=%v b=%v", errA, resB.err)
	}
	if linkA.epoch != resB.link.epoch {
		t.Fatalf("epoch mismatch: a=%s b=%s", linkA.epoch, resB.link.epoch)
	}

	tapA.mu.Lock()
	callerHelloRaw := tapA.lines[0]
	tapA.mu.Unlock()
	tapB.mu.Lock()
	calleeHelloRaw := tapB.lines[0]
	tapB.mu.Unlock()

	var callerHello, calleeHello hello
	if err := json.Unmarshal([]byte(callerHelloRaw), &callerHello); err != nil {
		t.Fatalf("unmarshal caller hello: %v", err)
	}
	if err := json.Unmarshal([]byte(calleeHelloRaw), &calleeHello); err != nil {
		t.Fatalf("unmarshal callee hello: %v", err)
	}
	transcript, err := json.Marshal([2]hello{callerHello, calleeHello})
	if err != nil {
		t.Fatal(err)
	}
	wantEpoch := circuit.SessionEpoch("comlink/local/v1/" + string(transcript))
	if linkA.epoch != wantEpoch {
		t.Fatalf("local link epoch = %s, want %s (prefix comlink/local/v1/)", linkA.epoch, wantEpoch)
	}
	legacyEpoch := circuit.SessionEpoch("github.com/WillBeebe/comlink/local/v1/" + string(transcript))
	if linkA.epoch == legacyEpoch {
		t.Fatal("local link epoch unexpectedly matched legacy prefix")
	}
}
