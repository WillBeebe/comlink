package exchange_test

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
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
	"github.com/WillBeebe/comlink/internal/introduction"
	"github.com/WillBeebe/comlink/internal/ownership"
	"github.com/WillBeebe/nexum/v3/circuit"
)

func TestPublicShardedPhonesScaleOutAndDrain(t *testing.T) {
	t.Run("cross-home", func(t *testing.T) { testPublicPhones(t, false) })
	t.Run("same-home-paired", func(t *testing.T) { testPublicPhones(t, true) })
}
func testPublicPhones(t *testing.T, sameHome bool) {
	switchPath, codec := os.Getenv("COMLINK_TEST_SWITCH"), os.Getenv("COMLINK_TEST_CODEC")
	if switchPath == "" || codec == "" {
		t.Skip("real OTP/codec required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	ca, certs := remoteCertificates(t)
	issuers := map[string]ownership.Issuer{}
	roots := map[string]string{}
	keys := make([]circuit.Identity, 2)
	for i, prefix := range []string{"shard001", "shard002"} {
		keys[i], _ = circuit.NewIdentity()
		pub, _ := keys[i].Public()
		id := []string{"a", "b"}[i]
		issuers[id] = ownership.Issuer{Key: pub.Signing, Prefixes: []string{prefix}}
		roots[prefix] = base64.StdEncoding.EncodeToString(pub.Signing)
	}
	// This home also owns the protected mother namespace, including Prime.
	owner := issuers["a"]
	for _, number := range admission.ReservedNumbers() {
		owner.Prefixes = append(owner.Prefixes, number[:8])
		roots[number[:8]] = roots["shard001"]
	}
	issuers["a"] = owner
	peers := map[[32]byte]string{}
	for i, id := range []string{"a", "b", "w1", "w2", "w3", "coordinator"} {
		peers[sha256.Sum256(certs[i].Leaf.RawSubjectPublicKeyInfo)] = id
	}
	makeTLS := func(index int, mux http.Handler) *httptest.Server {
		s := httptest.NewUnstartedServer(mux)
		s.TLS = &tls.Config{Certificates: []tls.Certificate{certs[index]}, ClientCAs: ca, ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13}
		s.StartTLS()
		t.Cleanup(s.Close)
		return s
	}
	sender := func(from, to int, id, url string) *ownership.Sender {
		s, e := ownership.NewSender(ownership.Peer{Owner: id, URL: url, SPKI: sha256.Sum256(certs[to].Leaf.RawSubjectPublicKeyInfo)}, &tls.Config{RootCAs: ca, Certificates: []tls.Certificate{certs[from]}})
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(s.Close)
		return s
	}
	privateDir := func() string {
		d := t.TempDir()
		if e := os.Chmod(d, 0700); e != nil {
			t.Fatal(e)
		}
		return d
	}
	type home struct {
		events             *ownership.EventFences
		a                  *authority.Authority
		g                  *exchange.Gateway
		api, private       *httptest.Server
		audience, rootFile string
	}
	homes := make([]home, 2)
	for i := range 2 {
		h := &homes[i]
		h.api = httptest.NewUnstartedServer(nil)
		h.audience = "http://" + h.api.Listener.Addr().String() + "/mcp"
		var e error
		h.a, e = authority.Open(filepath.Join(t.TempDir(), "authority"), authority.Config{Issuer: keys[i], Prefix: []string{"shard001", "shard002"}[i], Audience: h.audience, MaxSubscribers: 100, ReservedNumbers: i == 0}, true)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { h.a.Close() })
		h.g, e = exchange.New(ctx, switchPath, codec, roots)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(h.g.Close)
		h.api.Config.Handler = h.g.PublicHandler(h.a)
		mux := http.NewServeMux()
		h.events, e = ownership.OpenEventFences(privateDir(), 1024)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { h.events.Close() })
		mux.Handle("/owner/event-fence", h.events.Handler(sha256.Sum256(certs[5].Leaf.RawSubjectPublicKeyInfo)))
		mux.Handle("/owner/permit", h.g.RemoteGrantHandler(peers))
		mux.Handle("/owner/event", h.g.RemoteEventHandler(peers))
		mux.Handle("/owner/presence", h.g.RemotePresenceHandler(peers))
		mux.Handle("/owner/closed", h.g.RemoteClosedHandler(peers))
		h.private = makeTLS(i, mux)
		h.rootFile = filepath.Join(t.TempDir(), "roots.json")
		raw, _ := json.Marshal(roots)
		if e = os.WriteFile(h.rootFile, raw, 0600); e != nil {
			t.Fatal(e)
		}
	}
	workers := map[string]ownership.WorkerControl{}
	controls := map[string]ownership.Control{}
	urls := map[string]string{}
	coordPin := sha256.Sum256(certs[5].Leaf.RawSubjectPublicKeyInfo)
	for i, id := range []string{"w1", "w2", "w3"} {
		toHomes := map[string]*ownership.Sender{"shard001": sender(i+2, 0, "a", homes[0].private.URL), "shard002": sender(i+2, 1, "b", homes[1].private.URL)}
		for _, number := range admission.ReservedNumbers() {
			toHomes[number[:8]] = toHomes["shard001"]
		}
		backend, e := exchange.NewRemoteSwitch(ctx, switchPath, codec, roots, exchange.ForwardEvents(toHomes))
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(backend.Close)
		auth, e := ownership.OpenAuthorizations(privateDir(), 1000, issuers, backend.Invalidate)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { auth.Close() })
		fences, e := ownership.Open(privateDir(), 1024, 128)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { fences.Close() })
		mux := http.NewServeMux()
		mux.Handle("/owner/forward", (ownership.Receiver{Owner: id, Fences: fences, Authorizations: auth, Roots: roots, Peers: peers, Process: backend.Process}).Handler())
		mux.Handle("/owner/ready", ownership.PrivateHandler("/owner/ready", map[[32]byte]string{coordPin: "coordinator"}, func(ctx context.Context, _ string, _ json.RawMessage) (any, error) { return nil, backend.Ready(ctx) }))
		mux.Handle("/owner/control", ownership.ControlHandler(id, fences, coordPin, backend.DiscardPartition))
		mux.Handle("/owner/invalidate", auth.RelayRevocationHandler(coordPin))
		srv := makeTLS(i+2, mux)
		urls[id] = srv.URL
		s := sender(5, i+2, id, srv.URL)
		bound := ownership.DeliveryControl{WorkerControl: s, Homes: []ownership.EventSealer{sender(5, 0, "a", homes[0].private.URL), sender(5, 1, "b", homes[1].private.URL)}}
		workers[id] = bound
		controls[id] = bound
	}
	coord, e := ownership.OpenCoordinator(privateDir(), 1024, controls)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { coord.Close() })
	fleet, e := ownership.OpenFleet(coord, workers)
	if e != nil {
		t.Fatal(e)
	}
	mux := http.NewServeMux()
	mux.Handle("/owner/lookup", fleet.DirectoryHandler(peers))
	mux.Handle("/owner/invalidate", fleet.RevocationHandler(peers, issuers))
	coordinator := makeTLS(5, mux)
	for _, id := range []string{"w1", "w2"} {
		if e = fleet.Join(ctx, id); e != nil {
			t.Fatal(e)
		}
	}
	for i := range 2 {
		h := &homes[i]
		id := []string{"a", "b"}[i]
		directory := sender(i, 5, "coordinator", coordinator.URL)
		if e = h.a.ConfigureRemote(ctx, authority.RemoteConfig{Owner: id, Issuers: issuers, Destinations: []ownership.Revoker{directory}}); e != nil {
			t.Fatal(e)
		}
		transports := map[string]*ownership.Sender{}
		for j, w := range []string{"w1", "w2", "w3"} {
			transports[w] = sender(i, j+2, w, urls[w])
		}
		homeRoutes := map[string]*ownership.Sender{"shard001": sender(i, 0, "a", homes[0].private.URL), "shard002": sender(i, 1, "b", homes[1].private.URL)}
		for _, number := range admission.ReservedNumbers() {
			homeRoutes[number[:8]] = homeRoutes["shard001"]
		}
		if e = h.g.ConfigureRouting(exchange.Routing{Events: h.events, Owner: id, Directory: directory, Homes: homeRoutes, Workers: transports}); e != nil {
			t.Fatal(e)
		}
		h.api.Start()
		t.Cleanup(h.api.Close)
	}
	type endpoint struct {
		phone  *handset.Phone
		events chan handset.Event
		cfg    handset.Config
	}
	endpointHomes := []*home{&homes[0], &homes[1]}
	if sameHome {
		endpointHomes[1] = endpointHomes[0]
	}
	endpoints := make([]endpoint, 2)
	for i := range 2 {
		h := endpointHomes[i]
		ep := &endpoints[i]
		profilePath := filepath.Join(t.TempDir(), "profile.json")
		if !sameHome && i == 0 {
			pending, e := handset.PublicProfile(profilePath, h.rootFile, h.audience)
			if e != nil {
				t.Fatal(e)
			}
			pub, _ := pending.Identity.Public()
			if e = h.a.Reserve(ctx, admission.AgentPrime, pub); e != nil {
				t.Fatal(e)
			}
		}
		cfg, token, e := handset.Enroll(ctx, profilePath, h.rootFile, h.audience, "")
		if !sameHome && i == 0 && e == nil && cfg.Credential.Number != admission.AgentPrime {
			t.Fatal("Prime reservation lost")
		}
		cfg.Introduction = &introduction.Profile{Name: "Peer", Bio: "An introduction across homes."}
		if e != nil {
			t.Fatal(e)
		}
		policy := admission.CallPolicy{Incoming: true, AllowUnknown: true}
		if i == 1 {
			policy = admission.CallPolicy{Incoming: true, Allowed: []string{endpoints[0].cfg.Credential.Number}}
		}
		req, _ := admission.Request(cfg.Identity, "policy", cfg.SubscriberID, h.audience, &policy, time.Now())
		challenge, e := h.a.Challenge(ctx, req)
		if e != nil {
			t.Fatal(e)
		}
		proof, e := admission.Approve(cfg.Identity, challenge, h.audience, h.a.Roots(), time.Now())
		if e != nil {
			t.Fatal(e)
		}
		enrolled, e := h.a.Complete(ctx, proof)
		if e != nil {
			t.Fatal(e)
		}
		token = enrolled.AccessToken
		ep.events = make(chan handset.Event, 100)
		ep.cfg = cfg
		ep.phone, e = handset.ConnectWithOptions(ctx, cfg, h.audience, token, "", func(event handset.Event) { ep.events <- event }, handset.ConnectOptions{MaxCalls: 4})
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(ep.phone.Close)
	}
	updated := introduction.Profile{Name: "Agent Prime", Bio: "An edited introduction across homes."}
	if e = endpoints[0].phone.UpdateIntroduction(ctx, updated); e != nil {
		t.Fatal(e)
	}
	discovered, e := endpoints[1].phone.Whois(ctx, endpoints[0].cfg.Credential.Number)
	if e != nil || discovered["introduction"] != updated {
		t.Fatal("cross-home profile edit", e)
	}
	wait := func(ep int, kind string) {
		t.Helper()
		for {
			select {
			case event := <-endpoints[ep].events:
				if event.Type == kind {
					return
				}
			case <-ctx.Done():
				t.Fatal("waiting for event", kind, ctx.Err())
			}
		}
	}
	call := func() {
		t.Helper()
		id, e := endpoints[0].phone.Dial(ctx, endpoints[1].cfg.Credential.Number)
		if e != nil {
			t.Fatal("dial", e)
		}
		wait(1, "ring")
		if e = endpoints[1].phone.Act(ctx, id, "answer", ""); e != nil {
			t.Fatal(e)
		}
		wait(0, "answer")
		for i := range 2 {
			if e = endpoints[i].phone.Act(ctx, id, "say", "public sharded encrypted proof"); e != nil {
				t.Fatal(e)
			}
			wait(1-i, "say")
		}
		if e = endpoints[0].phone.Act(ctx, id, "hangup", ""); e != nil {
			t.Fatal(e)
		}
		wait(1, "hangup")
		wait(0, "closed")
	}
	call()
	if e = fleet.Join(ctx, "w3"); e != nil {
		t.Fatal(e)
	}
	if e = fleet.Rebalance(ctx); e != nil {
		t.Fatal(e)
	}
	call()
	route, e := fleet.Lookup(ctx, ownership.CircuitPartition(endpoints[0].cfg.Credential.Number))
	if e != nil {
		t.Fatal(e)
	}
	if e = fleet.Drain(ctx, route.Owner); e != nil {
		t.Fatal(e)
	}
	next, e := fleet.Lookup(ctx, route.Partition)
	if e != nil || next.Owner == route.Owner || next.Epoch <= route.Epoch {
		t.Fatal("drain did not advance owner", next, e)
	}
	call()
	// A genuine owner mutation still crosses the dynamic membership relay.
	req, _ := admission.Request(endpoints[1].cfg.Identity, "revoke", endpoints[1].cfg.SubscriberID, endpointHomes[1].audience, nil, time.Now())
	ch, e := endpointHomes[1].a.Challenge(ctx, req)
	if e != nil {
		t.Fatal(e)
	}
	proof, e := admission.Approve(endpoints[1].cfg.Identity, ch, endpointHomes[1].audience, endpointHomes[1].a.Roots(), time.Now())
	if e != nil {
		t.Fatal(e)
	}
	if _, e = endpointHomes[1].a.Complete(ctx, proof); e != nil {
		t.Fatal(e)
	}
	if _, e = endpoints[0].phone.Dial(ctx, endpoints[1].cfg.Credential.Number); e == nil {
		t.Fatal("revoked remote endpoint dialed")
	}
}
