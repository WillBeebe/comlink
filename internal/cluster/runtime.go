// Package cluster wires private shard workers and persistent home/coordinator
// roles. Cloud lifecycle hooks must join before routing and drain before stop.
package cluster

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/WillBeebe/comlink/internal/authority"
	"github.com/WillBeebe/comlink/internal/exchange"
	"github.com/WillBeebe/comlink/internal/hottls"
	"github.com/WillBeebe/comlink/internal/ownership"
	"github.com/WillBeebe/nexum/v3/circuit"
)

type Peer struct {
	URL  string `json:"url"`
	SPKI string `json:"spki"`
	Role string `json:"role"`
}
type Config struct {
	Role              string                      `json:"role"`
	Owner             string                      `json:"owner"`
	State             string                      `json:"state"`
	Listen            string                      `json:"listen"`
	Certificate       string                      `json:"certificate"`
	Key               string                      `json:"key"`
	CA                string                      `json:"ca"`
	Peers             map[string]Peer             `json:"peers"`
	Issuers           map[string]ownership.Issuer `json:"issuers"`
	Coordinator       string                      `json:"coordinator"`
	AdminSPKI         string                      `json:"admin_spki"`
	Switch            string                      `json:"switch"`
	Codec             string                      `json:"codec"`
	IssuerFile        string                      `json:"issuer_file"`
	ReservedNumbers   bool                        `json:"reserved_numbers,omitempty"`
	Prefix            string                      `json:"prefix"`
	Audience          string                      `json:"audience"`
	PublicListen      string                      `json:"public_listen"`
	PublicCertificate string                      `json:"public_certificate"`
	PublicKey         string                      `json:"public_key"`
	Initialize        bool                        `json:"initialize"`
	MaxSubscribers    int                         `json:"max_subscribers"`
	StatsOrigins      []string                    `json:"stats_origins,omitempty"`
}

func Load(path string) (Config, error) {
	var cfg Config
	raw, err := exchange.ReadPrivate(path)
	if err != nil {
		return cfg, err
	}
	if err = json.Unmarshal(raw, &cfg); err != nil {
		return cfg, err
	}
	return cfg, nil
}
func pin(value string) (out [32]byte, err error) {
	b, e := hex.DecodeString(value)
	if e != nil || len(b) != 32 {
		return out, errors.New("32-byte peer SPKI required")
	}
	copy(out[:], b)
	return out, nil
}
func transport(cfg Config) (*tls.Config, map[string]*ownership.Sender, map[[32]byte]string, error) {
	if _, err := exchange.ReadPrivate(cfg.Key); err != nil {
		return nil, nil, nil, err
	}
	cert, err := tls.LoadX509KeyPair(cfg.Certificate, cfg.Key)
	if err != nil {
		return nil, nil, nil, err
	}
	raw, err := os.ReadFile(cfg.CA)
	if err != nil || len(raw) > 1024*1024 {
		return nil, nil, nil, errors.New("private CA required")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(raw) {
		return nil, nil, nil, errors.New("invalid private CA")
	}
	config := &tls.Config{RootCAs: roots, ClientCAs: roots, Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13}
	senders := map[string]*ownership.Sender{}
	pins := map[[32]byte]string{}
	for id, p := range cfg.Peers {
		key, err := pin(p.SPKI)
		if err != nil {
			return nil, nil, nil, err
		}
		if _, ok := pins[key]; ok {
			return nil, nil, nil, errors.New("peer keys must be distinct")
		}
		pins[key] = id
		s, err := ownership.NewSender(ownership.Peer{Owner: id, URL: p.URL, SPKI: key}, config)
		if err != nil {
			return nil, nil, nil, err
		}
		senders[id] = s
	}
	return config, senders, pins, nil
}
func privateDir(root, name string) (string, error) {
	p := filepath.Join(root, name)
	if err := os.MkdirAll(p, 0700); err != nil {
		return "", err
	}
	return p, nil
}
func Run(ctx context.Context, cfg Config) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	host, _, err := net.SplitHostPort(cfg.Listen)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil || (!ip.IsPrivate() && !ip.IsLoopback()) {
		return errors.New("private listener must bind a private or loopback address")
	}
	tlsConfig, senders, pins, err := transport(cfg)
	if err != nil {
		return err
	}
	defer func() {
		for _, s := range senders {
			s.Close()
		}
	}()
	coordinator := senders[cfg.Coordinator]
	coordPeer, ok := cfg.Peers[cfg.Coordinator]
	if !ok || coordinator == nil {
		return errors.New("coordinator peer required")
	}
	coordPin, err := pin(coordPeer.SPKI)
	if err != nil {
		return err
	}
	roots := map[string]string{}
	homes := map[string]*ownership.Sender{}
	workers := map[string]*ownership.Sender{}
	for id, v := range cfg.Issuers {
		if len(v.Key) != ed25519.PublicKeySize || senders[id] == nil {
			return errors.New("home issuer peer required")
		}
		for _, prefix := range v.Prefixes {
			if len(prefix) != 8 || roots[prefix] != "" {
				return errors.New("unique issuer prefixes required")
			}
			roots[prefix] = base64.StdEncoding.EncodeToString(v.Key)
			homes[prefix] = senders[id]
		}
	}
	for id, p := range cfg.Peers {
		if p.Role == "worker" {
			workers[id] = senders[id]
		}
	}
	mux := http.NewServeMux()
	var public *http.Server
	var workerDone <-chan struct{}
	switch cfg.Role {
	case "worker":
		backend, err := exchange.NewRemoteSwitch(ctx, cfg.Switch, cfg.Codec, roots, exchange.ForwardEvents(homes))
		if err != nil {
			return err
		}
		defer backend.Close()
		workerDone = backend.Bridge.Done()
		dir, err := privateDir(cfg.State, "fences")
		if err != nil {
			return err
		}
		fences, err := ownership.Open(dir, 65536, 1024)
		if err != nil {
			return err
		}
		defer fences.Close()
		dir, err = privateDir(cfg.State, "generations")
		if err != nil {
			return err
		}
		auth, err := ownership.OpenAuthorizations(dir, 10000000, cfg.Issuers, backend.Invalidate)
		if err != nil {
			return err
		}
		defer auth.Close()
		mux.Handle("/owner/ready", ownership.PrivateHandler("/owner/ready", map[[32]byte]string{coordPin: "coordinator"}, func(ctx context.Context, _ string, _ json.RawMessage) (any, error) { return nil, backend.Ready(ctx) }))
		mux.Handle("/owner/control", ownership.ControlHandler(cfg.Owner, fences, coordPin, backend.DiscardPartition))
		mux.Handle("/owner/invalidate", auth.RelayRevocationHandler(coordPin))
		mux.Handle("/owner/forward", (ownership.Receiver{Owner: cfg.Owner, Fences: fences, Authorizations: auth, Roots: roots, Peers: pins, Process: backend.Process}).Handler())
	case "coordinator":
		controls := map[string]ownership.Control{}
		nodes := map[string]ownership.WorkerControl{}
		for id, s := range workers {
			receivers := []ownership.EventSealer{}
			for home := range cfg.Issuers {
				receivers = append(receivers, senders[home])
			}
			bound := ownership.DeliveryControl{WorkerControl: s, Homes: receivers}
			controls[id] = bound
			nodes[id] = bound
		}
		dir, err := privateDir(cfg.State, "coordinator")
		if err != nil {
			return err
		}
		c, err := ownership.OpenCoordinator(dir, 65536, controls)
		if err != nil {
			return err
		}
		defer c.Close()
		fleet, err := ownership.OpenFleet(c, nodes)
		if err != nil {
			return err
		}
		admin, err := pin(cfg.AdminSPKI)
		if err != nil || admin == coordPin {
			return errors.New("separate lifecycle operator pin required")
		}
		mux.Handle("/owner/lookup", fleet.DirectoryHandler(pins))
		mux.Handle("/owner/invalidate", fleet.RevocationHandler(pins, cfg.Issuers))
		mux.Handle("/owner/fleet", fleet.AdminHandler(admin))
	case "home":
		raw, err := exchange.ReadPrivate(cfg.IssuerFile)
		if err != nil {
			return err
		}
		var key circuit.Identity
		if json.Unmarshal(raw, &key) != nil {
			return errors.New("invalid home issuer")
		}
		a, err := authority.Open(cfg.State, authority.Config{Issuer: key, Prefix: cfg.Prefix, Audience: cfg.Audience, MaxSubscribers: cfg.MaxSubscribers, ReservedNumbers: cfg.ReservedNumbers}, cfg.Initialize)
		if err != nil {
			return err
		}
		defer a.Close()
		g, err := exchange.New(ctx, cfg.Switch, cfg.Codec, roots)
		if err != nil {
			return err
		}
		defer g.Close()
		workerDone = g.Bridge.Done()
		limits, err := exchange.PublicRateLimitsFromEnv(os.Getenv)
		if err != nil {
			return err
		}
		if len(cfg.StatsOrigins) > 0 {
			limits.StatsOrigins = append([]string(nil), cfg.StatsOrigins...)
		}
		handler, err := g.PublicHandlerWithLimits(a, limits)
		if err != nil {
			return err
		}
		if err = a.ConfigureRemote(ctx, authority.RemoteConfig{Owner: cfg.Owner, Issuers: cfg.Issuers, Destinations: []ownership.Revoker{coordinator}}); err != nil {
			return err
		}
		dir, err := privateDir(cfg.State, "event-epochs")
		if err != nil {
			return err
		}
		events, err := ownership.OpenEventFences(dir, 65536)
		if err != nil {
			return err
		}
		defer events.Close()
		mux.Handle("/owner/event-fence", events.Handler(coordPin))
		if err = g.ConfigureRouting(exchange.Routing{Events: events, Owner: cfg.Owner, Directory: coordinator, Homes: homes, Workers: workers}); err != nil {
			return err
		}
		mux.Handle("/owner/permit", g.RemoteGrantHandler(pins))
		mux.Handle("/owner/presence", g.RemotePresenceHandler(pins))
		mux.Handle("/owner/event", g.RemoteEventHandler(pins))
		mux.Handle("/owner/closed", g.RemoteClosedHandler(pins))
		if (cfg.PublicCertificate == "") != (cfg.PublicKey == "") {
			return errors.New("both public_certificate and public_key are required when configuring public TLS")
		}
		public = &http.Server{Addr: cfg.PublicListen, Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 8192, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13}}
		if cfg.PublicCertificate != "" {
			resource, err := url.Parse(cfg.Audience)
			if err != nil {
				return err
			}
			reloader, err := hottls.New(cfg.PublicCertificate, cfg.PublicKey, resource.Hostname())
			if err != nil {
				return err
			}
			public.TLSConfig.GetCertificate = reloader.GetCertificate
			reload := make(chan os.Signal, 1)
			signal.Notify(reload, syscall.SIGHUP)
			defer signal.Stop(reload)
			go func() {
				for {
					select {
					case <-ctx.Done():
						return
					case <-reload:
						// Invalid replacement keeps the last valid certificate.
						if reloader.Reload() != nil {
							fmt.Fprintln(os.Stderr, "TLS reload refused; retaining last valid certificate")
						} else {
							fmt.Fprintln(os.Stderr, "TLS certificate reloaded")
						}
					}
				}
			}()
		}
	default:
		return errors.New("role must be home, worker or coordinator")
	}
	listener, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return err
	}
	defer listener.Close()
	server := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16384, TLSConfig: tlsConfig}
	done := make(chan error, 2)
	go func() { done <- server.Serve(tls.NewListener(listener, tlsConfig)) }()
	shutdownServer := func(s *http.Server) {
		if s == nil {
			return
		}
		drainCtx, drainCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer drainCancel()
		if err := s.Shutdown(drainCtx); err != nil {
			_ = s.Close()
		}
	}
	defer shutdownServer(server)
	if public != nil {
		host, _, err := net.SplitHostPort(cfg.PublicListen)
		if err != nil {
			return err
		}
		if cfg.PublicCertificate == "" && !net.ParseIP(host).IsLoopback() {
			return errors.New("public listener requires TLS")
		}
		go func() {
			if cfg.PublicCertificate != "" {
				done <- public.ListenAndServeTLS("", "")
			} else {
				done <- public.ListenAndServe()
			}
		}()
		defer shutdownServer(public)
	}
	select {
	case err := <-done:
		if err != http.ErrServerClosed {
			return err
		}
	case <-workerDone:
		return errors.New("circuit switch runtime unavailable; retained-owner recovery required")
	case <-ctx.Done():
	}
	return nil
}

// Operate is used by an authenticated cloud lifecycle hook. Success of drain is
// required before completing a termination hook; a timeout must abandon it.
func Operate(ctx context.Context, cfg Config, operation, owner string) error {
	_, senders, _, err := transport(cfg)
	if err != nil {
		return err
	}
	defer func() {
		for _, s := range senders {
			s.Close()
		}
	}()
	c := senders[cfg.Coordinator]
	if c == nil {
		return errors.New("coordinator required")
	}
	return c.Fleet(ctx, operation, owner)
}
