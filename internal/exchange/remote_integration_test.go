package exchange_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/WillBeebe/comlink/internal/admission"
	"github.com/WillBeebe/comlink/internal/authority"
	"github.com/WillBeebe/comlink/internal/exchange"
	"github.com/WillBeebe/comlink/internal/handset"
	"github.com/WillBeebe/comlink/internal/ownership"
	"github.com/WillBeebe/nexum/v3/circuit"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type remoteBearer struct{ token string }

func (b remoteBearer) RoundTrip(r *http.Request) (*http.Response, error) {
	q := r.Clone(r.Context())
	q.Header = r.Header.Clone()
	q.Header.Set("Authorization", "Bearer "+b.token)
	return http.DefaultTransport.RoundTrip(q)
}
func remoteCertificates(t *testing.T) (*x509.CertPool, []tls.Certificate) {
	t.Helper()
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	root := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, root, root, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	root, _ = x509.ParseCertificate(der)
	ca := x509.NewCertPool()
	ca.AddCert(root)
	var certs []tls.Certificate
	for i := range 8 {
		pub, k, _ := ed25519.GenerateKey(rand.Reader)
		leaf := &x509.Certificate{SerialNumber: big.NewInt(int64(i + 2)), NotBefore: root.NotBefore, NotAfter: root.NotAfter, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
		der, err := x509.CreateCertificate(rand.Reader, leaf, root, pub, key)
		if err != nil {
			t.Fatal(err)
		}
		leaf, _ = x509.ParseCertificate(der)
		certs = append(certs, tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k, Leaf: leaf})
	}
	return ca, certs
}
func TestRemoteConsentThroughMCPGrantsAndOTP(t *testing.T) {
	switchPath, codec := os.Getenv("COMLINK_TEST_SWITCH"), os.Getenv("COMLINK_TEST_CODEC")
	if switchPath == "" || codec == "" {
		t.Skip("real OTP/codec required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	ca, certs := remoteCertificates(t)
	ownerA, _ := circuit.NewIdentity()
	ownerB, _ := circuit.NewIdentity()
	pubA, _ := ownerA.Public()
	pubB, _ := ownerB.Public()
	issuers := map[string]ownership.Issuer{"a": {Key: pubA.Signing, Prefixes: []string{"remote01"}}, "b": {Key: pubB.Signing, Prefixes: []string{"remote02"}}}
	type home struct {
		api             *httptest.Server
		authority       *authority.Authority
		gateway         *exchange.Gateway
		audience, roots string
		cfg             authority.Config
	}
	newHome := func(id string, key circuit.Identity, prefix string) *home {
		api := httptest.NewUnstartedServer(nil)
		audience := "http://" + api.Listener.Addr().String() + "/mcp"
		dir := t.TempDir()
		cfg := authority.Config{Issuer: key, Prefix: prefix, Audience: audience, MaxSubscribers: 10}
		a, err := authority.Open(filepath.Join(dir, "state"), cfg, true)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { a.Close() })
		g, err := exchange.New(ctx, switchPath, codec, a.Roots())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(g.Close)
		api.Config.Handler = g.PublicHandler(a)
		api.Start()
		t.Cleanup(api.Close)
		roots := filepath.Join(dir, "roots.json")
		raw, _ := json.Marshal(a.Roots())
		if err = os.WriteFile(roots, raw, 0600); err != nil {
			t.Fatal(err)
		}
		return &home{api, a, g, audience, roots, cfg}
	}
	a, b := newHome("a", ownerA, "remote01"), newHome("b", ownerB, "remote02")
	roots := a.authority.Roots()
	for p, k := range b.authority.Roots() {
		roots[p] = k
	}
	events := make(chan json.RawMessage, 32)
	var closeToA, closeToB *ownership.Sender
	backend, err := exchange.NewRemoteSwitch(ctx, switchPath, codec, roots, func(ctx context.Context, ep exchange.RemoteEndpoint, event json.RawMessage) error {
		var terminal struct {
			Type string `json:"type"`
			Call string `json:"call"`
		}
		_ = json.Unmarshal(event, &terminal)
		if terminal.Type == "closed" {
			transport := closeToA
			if ep.Owner == "b" {
				transport = closeToB
			}
			if transport == nil {
				return ownership.ErrFenced
			}
			if err := transport.Closed(ctx, ownership.Closure{Route: ep.Route, Number: ep.Number, Call: terminal.Call, Generation: ep.Generation}); err != nil {
				return err
			}
		}

		select {
		case events <- append(json.RawMessage(nil), event...):
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(backend.Close)
	privateDir := t.TempDir()
	os.Chmod(privateDir, 0700)
	grants, err := ownership.OpenAuthorizations(privateDir, 100, issuers, backend.Invalidate)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { grants.Close() })
	fenceDir := t.TempDir()
	os.Chmod(fenceDir, 0700)
	fences, err := ownership.Open(fenceDir, 10, 32)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { fences.Close() })
	peers := map[[32]byte]string{sha256.Sum256(certs[0].Leaf.RawSubjectPublicKeyInfo): "a", sha256.Sum256(certs[1].Leaf.RawSubjectPublicKeyInfo): "b"}
	mux := http.NewServeMux()
	mux.Handle("/owner/permit", b.gateway.RemoteGrantHandler(peers))
	mux.Handle("/owner/closed", b.gateway.RemoteClosedHandler(peers))
	mux.Handle("/owner/invalidate", grants.RevocationHandler(peers))
	mux.Handle("/owner/forward", (ownership.Receiver{Owner: "b", Fences: fences, Authorizations: grants, Roots: roots, Peers: peers, Consume: backend.Consume}).Handler())
	server := httptest.NewUnstartedServer(mux)
	server.TLS = &tls.Config{Certificates: []tls.Certificate{certs[1]}, ClientCAs: ca, ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13}
	server.StartTLS()
	t.Cleanup(server.Close)
	sender := func(cert tls.Certificate) *ownership.Sender {
		s, err := ownership.NewSender(ownership.Peer{Owner: "b", URL: server.URL, SPKI: sha256.Sum256(certs[1].Leaf.RawSubjectPublicKeyInfo)}, &tls.Config{RootCAs: ca, Certificates: []tls.Certificate{cert}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(s.Close)
		return s
	}
	fromA, fromB := sender(certs[0]), sender(certs[1])
	aMux := http.NewServeMux()
	aMux.Handle("/owner/permit", a.gateway.RemoteGrantHandler(peers))
	aMux.Handle("/owner/closed", a.gateway.RemoteClosedHandler(peers))
	privateA := httptest.NewUnstartedServer(aMux)
	privateA.TLS = &tls.Config{Certificates: []tls.Certificate{certs[0]}, ClientCAs: ca, ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13}
	privateA.StartTLS()
	t.Cleanup(privateA.Close)
	grantFromB, err := ownership.NewSender(ownership.Peer{Owner: "a", URL: privateA.URL, SPKI: sha256.Sum256(certs[0].Leaf.RawSubjectPublicKeyInfo)}, &tls.Config{RootCAs: ca, Certificates: []tls.Certificate{certs[1]}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(grantFromB.Close)
	closeToA, closeToB = grantFromB, fromB
	if err = a.authority.ConfigureRemote(ctx, authority.RemoteConfig{Owner: "a", Issuers: issuers, Destinations: []ownership.Revoker{fromA}}); err != nil {
		t.Fatal(err)
	}
	if err = b.authority.ConfigureRemote(ctx, authority.RemoteConfig{Owner: "b", Issuers: issuers, Destinations: []ownership.Revoker{fromB}}); err != nil {
		t.Fatal(err)
	}
	type endpoint struct {
		cfg         handset.Config
		token, path string
		session     *mcp.ClientSession
	}
	enroll := func(h *home) *endpoint {
		path := filepath.Join(t.TempDir(), "profile.json")
		cfg, token, err := handset.Enroll(ctx, path, h.roots, h.audience, "")
		if err != nil {
			t.Fatal(err)
		}
		return &endpoint{cfg: cfg, token: token, path: path}
	}
	connect := func(h *home, e *endpoint) {
		client := mcp.NewClient(&mcp.Implementation{Name: "remote-integration", Version: "1"}, nil)
		s, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: h.audience, HTTPClient: &http.Client{Transport: remoteBearer{e.token}}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		e.session = s
		t.Cleanup(func() { s.Close() })
		out, err := s.CallTool(ctx, &mcp.CallToolParams{Name: "register", Arguments: map[string]any{"credential": e.cfg.Credential, "proof": circuit.RegistrationProof(e.cfg.Identity, s.ID())}})
		if err != nil || out.IsError {
			t.Fatal("register", err, out)
		}
	}
	alice, bob := enroll(a), enroll(b)
	connect(a, alice)
	connect(b, bob)
	ephemA, _ := circuit.Ephemeral()
	ephemB, _ := circuit.Ephemeral()
	dial := circuit.Packet{Kind: "comlink.circuit", Epoch: circuit.SessionEpoch(alice.session.ID()), Call: circuit.RandomID(), From: alice.cfg.Credential.Number, To: bob.cfg.Credential.Number, Type: "dial", Seq: 1, Key: ephemA.PublicKey().Bytes()}
	dial.Sign(alice.cfg.Identity)
	route := ownership.Route{Partition: ownership.CircuitPartition(dial.From), Owner: "b", Epoch: 1}
	if err = fences.Activate(ctx, route, func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
	request := func(p circuit.Packet) authority.PermitRequest {
		credential := alice.cfg.Credential
		if p.From == bob.cfg.Credential.Number {
			credential = bob.cfg.Credential
		}
		return authority.PermitRequest{Route: route, Caller: dial.From, Callee: dial.To, Credential: credential, Packet: p}
	}
	req := request(dial)
	ga, err := a.gateway.RemotePermitForConnected(ctx, dial.From, req)
	if err != nil {
		t.Fatal(err)
	}
	var gb exchange.RemoteGrant
	if err = fromA.Grant(ctx, exchange.RemoteGrantRequest{Request: req, Sender: ga.Permit}, &gb); err == nil {
		t.Fatal("remote default consent allowed dial")
	}
	// Real owner-signed consent updates the generation and closes the old session.
	r, _ := admission.Request(bob.cfg.Identity, "policy", bob.cfg.SubscriberID, b.audience, &admission.CallPolicy{Incoming: true, Allowed: []string{dial.From}}, time.Now())
	challenge, err := b.authority.Challenge(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := admission.Approve(bob.cfg.Identity, challenge, b.audience, b.authority.Roots(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	enrolled, err := b.authority.Complete(ctx, proof)
	if err != nil {
		t.Fatal(err)
	}
	bob.token = enrolled.AccessToken
	connect(b, bob)
	send := func(p circuit.Packet) {
		req := request(p)
		source := a
		current, other := alice, bob
		transport := fromA
		if p.From == bob.cfg.Credential.Number {
			source = b
			current, other = bob, alice
			transport = fromB
		}
		local, err := source.gateway.RemotePermitForConnected(ctx, p.From, req)
		if err != nil {
			t.Fatal(err)
		}
		var remote exchange.RemoteGrant
		if source == a {
			err = transport.Grant(ctx, exchange.RemoteGrantRequest{Request: req, Sender: local.Permit}, &remote)
		} else {
			err = grantFromB.Grant(ctx, exchange.RemoteGrantRequest{Request: req, Sender: local.Permit}, &remote)
		}
		if err != nil {
			t.Fatal(err)
		}
		frame := ownership.Forward{Route: route, Credential: current.cfg.Credential, Recipient: other.cfg.Credential, Packet: p, Permits: []ownership.Permit{local.Permit, remote.Permit}}
		if err = transport.Send(ctx, frame); err != nil {
			t.Fatal("forward", p.Type, err)
		}
	}
	send(dial)
	state, err := circuit.Open(alice.cfg.Credential, bob.cfg.Credential, dial)
	if err != nil {
		t.Fatal(err)
	}
	answer := circuit.Packet{Kind: "comlink.circuit", Epoch: dial.Epoch, Call: dial.Call, From: dial.To, To: dial.From, Type: "answer", Seq: 1, Previous: state.Head, Key: ephemB.PublicKey().Bytes()}
	answer.Sign(bob.cfg.Identity)
	send(answer)
	state, err = circuit.Apply(state, answer)
	if err != nil {
		t.Fatal(err)
	}
	key, err := circuit.Key(ephemA, ephemB.PublicKey().Bytes(), state)
	if err != nil {
		t.Fatal(err)
	}
	say := circuit.Packet{Kind: "comlink.circuit", Epoch: dial.Epoch, Call: dial.Call, From: dial.From, To: dial.To, Type: "say", Seq: 2, Previous: state.Head}
	if err = circuit.Seal(key, []byte("remote consent OTP proof"), &say, alice.cfg.Identity); err != nil {
		t.Fatal(err)
	}
	send(say)
	received := false
	for !received {
		select {
		case raw := <-events:
			var event struct {
				Type   string         `json:"type"`
				Packet circuit.Packet `json:"packet"`
			}
			if json.Unmarshal(raw, &event) != nil {
				t.Fatal("event")
			}
			if event.Type == "say" {
				plain, err := circuit.Unseal(key, event.Packet, alice.cfg.Credential.Owner)
				if err != nil || string(plain) != "remote consent OTP proof" {
					t.Fatal("endpoint decryption", err)
				}
				received = true
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	state, err = circuit.Apply(state, say)
	if err != nil {
		t.Fatal(err)
	}
	reply := circuit.Packet{Kind: "comlink.circuit", Epoch: dial.Epoch, Call: dial.Call, From: dial.To, To: dial.From, Type: "say", Seq: 2, Previous: state.Head}
	if err = circuit.Seal(key, []byte("reverse remote proof"), &reply, bob.cfg.Identity); err != nil {
		t.Fatal(err)
	}
	send(reply)
	select {
	case raw := <-events:
		var event struct {
			Type   string         `json:"type"`
			Packet circuit.Packet `json:"packet"`
		}
		if json.Unmarshal(raw, &event) != nil || event.Type != "say" {
			t.Fatal("reverse event")
		}
		plain, err := circuit.Unseal(key, event.Packet, bob.cfg.Credential.Owner)
		if err != nil || string(plain) != "reverse remote proof" {
			t.Fatal("reverse decryption", err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	// Reserve a fresh sequence that has never been delivered, so rejection after
	// revoke cannot pass merely because the original say was already replayed.
	say.Seq = 3
	if err = circuit.Seal(key, []byte("must not deliver after revoke"), &say, alice.cfg.Identity); err != nil {
		t.Fatal(err)
	}
	// Keep a valid grant pair, then prove a real revoke rejects it remotely and
	// removes the OTP circuit, rather than merely rejecting future grant issuance.
	req = request(say)
	ga, err = a.gateway.RemotePermitForConnected(ctx, say.From, req)
	if err != nil {
		t.Fatal(err)
	}
	if err = fromA.Grant(ctx, exchange.RemoteGrantRequest{Request: req, Sender: ga.Permit}, &gb); err != nil {
		t.Fatal(err)
	}
	r, _ = admission.Request(bob.cfg.Identity, "revoke", bob.cfg.SubscriberID, b.audience, nil, time.Now())
	challenge, err = b.authority.Challenge(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	proof, err = admission.Approve(bob.cfg.Identity, challenge, b.audience, b.authority.Roots(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = b.authority.Complete(ctx, proof); err != nil {
		t.Fatal(err)
	}
	rawPresence, err := backend.Bridge.Call(ctx, map[string]any{"op": "whois", "number": bob.cfg.Credential.Number})
	if err != nil {
		t.Fatal(err)
	}
	var presence struct {
		Online bool `json:"online"`
	}
	if json.Unmarshal(rawPresence, &presence) != nil || presence.Online {
		t.Fatal("revocation left recipient registered in OTP")
	}
	if err = fromA.Send(ctx, ownership.Forward{Route: route, Credential: alice.cfg.Credential, Recipient: bob.cfg.Credential, Packet: say, Permits: []ownership.Permit{ga.Permit, gb.Permit}}); err == nil {
		t.Fatal("revoked remote grant delivered")
	}
	if err = fromA.Grant(ctx, exchange.RemoteGrantRequest{Request: req, Sender: ga.Permit}, &gb); err == nil {
		t.Fatal("revoked endpoint granted consent")
	}
}
