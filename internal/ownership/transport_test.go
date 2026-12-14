package ownership

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/WillBeebe/nexum/v3/circuit"
)

func certificates(t *testing.T) (*x509.CertPool, tls.Certificate, tls.Certificate) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-owner-ca"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	raw, err := x509.CreateCertificate(rand.Reader, ca, ca, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, err = x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	leaf := func(n int64) tls.Certificate {
		pub, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		c := &x509.Certificate{SerialNumber: big.NewInt(n), NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
		raw, err := x509.CreateCertificate(rand.Reader, c, ca, pub, key)
		if err != nil {
			t.Fatal(err)
		}
		c, err = x509.ParseCertificate(raw)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{raw}, PrivateKey: k, Leaf: c}
	}
	return roots, leaf(2), leaf(3)
}
func packet(t *testing.T) (Forward, map[string]string, []byte, circuit.Identity) {
	t.Helper()
	mother, err := circuit.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	sender, err := circuit.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	public, err := sender.Public()
	if err != nil {
		t.Fatal(err)
	}
	credential, err := circuit.Mint(mother, "route000"+strings.Repeat("a", 120), public)
	if err != nil {
		t.Fatal(err)
	}
	p := circuit.Packet{Kind: "comlink.circuit", Epoch: circuit.SessionEpoch("synthetic-owner-session"), Call: circuit.RandomID(), From: credential.Number, To: "route000" + strings.Repeat("b", 120), Type: "say", Seq: 1}
	key := make([]byte, 32)
	if _, err = rand.Read(key); err != nil {
		t.Fatal(err)
	}
	if err = circuit.Seal(key, []byte("ephemeral owner routing proof"), &p, sender); err != nil {
		t.Fatal(err)
	}
	return Forward{Credential: credential, Packet: p}, map[string]string{"route000": base64.StdEncoding.EncodeToString(credential.Mother)}, key, mother
}

// Two actual mutually authenticated HTTPS receivers exercise stale-route
// refusal after handoff. Consume is a synthetic endpoint, not the public MCP
// authorization adapter; this does not claim that distributed consent exists.
func TestTwoOwnersRejectStaleRoutesAndEndpointForgery(t *testing.T) {
	ca, certA, certB := certificates(t)
	pinA := sha256.Sum256(certA.Leaf.RawSubjectPublicKeyInfo)
	pinB := sha256.Sum256(certB.Leaf.RawSubjectPublicKeyInfo)
	in, roots, key, mother := packet(t)
	ctx := context.Background()
	a := openTest(t, t.TempDir())
	b := openTest(t, t.TempDir())
	var deliveries atomic.Int32
	consume := func(ctx context.Context, source string, in Forward) error {
		if source != "box-a" && source != "box-b" {
			return ErrFenced
		}
		plain, err := circuit.Unseal(key, in.Packet, in.Credential.Owner)
		if err != nil {
			return err
		}
		if !bytes.Equal(plain, []byte("ephemeral owner routing proof")) {
			return errors.New("wrong plaintext")
		}
		deliveries.Add(1)
		return nil
	}
	server := func(owner string, f *Fences, cert tls.Certificate) *httptest.Server {
		authDir := t.TempDir()
		os.Chmod(authDir, 0700)
		pub, _ := mother.Public()
		grants, err := OpenAuthorizations(authDir, 100, map[string]Issuer{"box-a": {Key: pub.Signing, Prefixes: []string{"route000"}}}, func(context.Context, Invalidation) error { return nil })
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { grants.Close() })
		mux := http.NewServeMux()
		mux.Handle("/owner/control", ControlHandler(owner, f, pinA, func(context.Context, string) error { return nil }))
		mux.Handle("/owner/invalidate", grants.RevocationHandler(map[[32]byte]string{pinA: "box-a", pinB: "box-b"}))
		mux.Handle("/owner/forward", (Receiver{Authorizations: grants, Owner: owner, Fences: f, Roots: roots, Peers: map[[32]byte]string{pinA: "box-a", pinB: "box-b"}, Consume: consume}).Handler())
		s := httptest.NewUnstartedServer(mux)
		s.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, ClientCAs: ca, ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13}
		s.StartTLS()
		t.Cleanup(s.Close)
		return s
	}
	sa, sb := server("box-a", a, certA), server("box-b", b, certB)
	sender := func(owner, url string, pin [32]byte, cert tls.Certificate) *Sender {
		s, err := NewSender(Peer{owner, url, pin}, &tls.Config{RootCAs: ca, Certificates: []tls.Certificate{cert}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(s.Close)
		return s
	}
	toA, toB := sender("box-a", sa.URL, pinA, certA), sender("box-b", sb.URL, pinB, certA)
	sign := func() {
		in.Permits = nil
		for _, number := range []string{in.Packet.From, in.Packet.To} {
			p := Permit{Owner: "box-a", Number: number, Generation: 1, Route: in.Route, PacketHash: in.Packet.Hash(), Caller: in.Packet.From, Callee: in.Packet.To, ExpiresAt: time.Now().Add(PermitTTL)}
			p.Sign(mother.Signing)
			in.Permits = append(in.Permits, p)
		}
	}
	in.Route = Route{CircuitPartition(in.Packet.From), "box-a", 1}
	sign()
	coordinatorDir := t.TempDir()
	os.Chmod(coordinatorDir, 0700)
	coordinator, err := OpenCoordinator(coordinatorDir, 10, map[string]Control{"box-a": toA, "box-b": toB})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { coordinator.Close() })
	route, err := coordinator.Place(ctx, Route{Partition: CircuitPartition(in.Packet.From)}, "box-a")
	if err != nil || route != in.Route {
		t.Fatal(route, err)
	}
	if err := toA.Send(ctx, in); err != nil {
		t.Fatal(err)
	}

	stale := in
	in.Route = Route{CircuitPartition(in.Packet.From), "box-b", 2}
	sign()
	route, err = coordinator.Place(ctx, stale.Route, "box-b")
	if err != nil || route != in.Route {
		t.Fatal(route, err)
	}
	if err := toA.Send(ctx, stale); !errors.Is(err, ErrFenced) {
		t.Fatal("stale route delivered", err)
	}
	if err := toB.Send(ctx, in); err != nil {
		t.Fatal(err)
	}
	forged := in
	forged.Packet.Body = append([]byte(nil), in.Packet.Body...)
	forged.Packet.Body[0] ^= 1
	if err := toB.Send(ctx, forged); err == nil {
		t.Fatal("service TLS bypassed endpoint signature")
	}
	wrongPin := sender("box-b", sb.URL, pinA, certA)
	if err := wrongPin.Send(ctx, in); err == nil {
		t.Fatal("accepted wrong owner key")
	}
	rogue := sender("box-b", sb.URL, pinB, certB)
	if err := rogue.Seal(ctx, in.Route); err == nil {
		t.Fatal("data peer acquired coordinator powers")
	}
	if err := rogue.Invalidate(ctx, Invalidation{Owner: "box-a", Number: in.Packet.From, Minimum: 2}); err == nil {
		t.Fatal("peer revoked another owner identity")
	}
	if err := toB.Invalidate(ctx, Invalidation{Owner: "box-a", Number: in.Packet.From, Minimum: 2}); err != nil {
		t.Fatal(err)
	}
	if err := toB.Send(ctx, in); !errors.Is(err, ErrFenced) {
		t.Fatal("remote revocation did not fence delivery", err)
	}
	if deliveries.Load() != 2 {
		t.Fatal("unexpected delivery count", deliveries.Load())
	}
	// Durable state contains routing metadata, not even the opaque packet body.
	var count int
	if err := b.db.QueryRow(`SELECT count(*) FROM owner_epochs`).Scan(&count); err != nil || count != 1 {
		t.Fatal(count, err)
	}
}
