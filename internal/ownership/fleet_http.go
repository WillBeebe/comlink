package ownership

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"
)

const lifecycleTimeout = 10 * time.Minute

func PrivateHandler(path string, peers map[[32]byte]string, fn func(context.Context, string, json.RawMessage) (any, error)) http.Handler {
	return privateHandler(path, peers, 30*time.Second, fn)
}

func privateHandler(path string, peers map[[32]byte]string, timeout time.Duration, fn func(context.Context, string, json.RawMessage) (any, error)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		deny := func() { http.Error(w, "private operation refused", 409) }
		if q.Method != "POST" || q.URL.Path != path || q.URL.RawQuery != "" || q.TLS == nil || q.TLS.Version < tls.VersionTLS13 || len(q.TLS.VerifiedChains) == 0 || len(q.TLS.PeerCertificates) == 0 {
			deny()
			return
		}
		owner, ok := peers[sha256.Sum256(q.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo)]
		if !ok {
			deny()
			return
		}
		if http.NewResponseController(w).SetReadDeadline(time.Now().Add(5*time.Second)) != nil {
			deny()
			return
		}
		q.Body = http.MaxBytesReader(w, q.Body, 4096)
		defer q.Body.Close()
		raw, err := io.ReadAll(q.Body)
		if err != nil || !json.Valid(raw) {
			deny()
			return
		}
		ctx, cancel := context.WithTimeout(q.Context(), timeout)
		defer cancel()
		out, err := fn(ctx, owner, raw)
		if err != nil {
			deny()
			return
		}
		if out == nil {
			w.WriteHeader(204)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out)
	})
}
func (f *Fleet) DirectoryHandler(peers map[[32]byte]string) http.Handler {
	return PrivateHandler("/owner/lookup", peers, func(ctx context.Context, _ string, raw json.RawMessage) (any, error) {
		var in struct {
			Partition string `json:"partition"`
		}
		if json.Unmarshal(raw, &in) != nil {
			return nil, ErrFenced
		}
		return f.Lookup(ctx, in.Partition)
	})
}
func (f *Fleet) RevocationHandler(peers map[[32]byte]string, issuers map[string]Issuer) http.Handler {
	return PrivateHandler("/owner/invalidate", peers, func(ctx context.Context, source string, raw json.RawMessage) (any, error) {
		var in Invalidation
		if json.Unmarshal(raw, &in) != nil || source != in.Owner {
			return nil, ErrFenced
		}
		owned := false
		for _, p := range issuers[source].Prefixes {
			if len(p) == 8 && strings.HasPrefix(in.Number, p) {
				owned = true
			}
		}
		if !owned {
			return nil, ErrFenced
		}
		return nil, f.Invalidate(ctx, in)
	})
}

// RelayRevocationHandler accepts only the separately pinned coordinator. The
// coordinator has authenticated the home; this receiver rechecks its namespace.
func (a *Authorizations) RelayRevocationHandler(coordinator [32]byte) http.Handler {
	return PrivateHandler("/owner/invalidate", map[[32]byte]string{coordinator: "coordinator"}, func(ctx context.Context, _ string, raw json.RawMessage) (any, error) {
		var in Invalidation
		if json.Unmarshal(raw, &in) != nil {
			return nil, ErrFenced
		}
		return nil, a.Invalidate(ctx, in)
	})
}
func (f *Fleet) AdminHandler(admin [32]byte) http.Handler {
	return privateHandler("/owner/fleet", map[[32]byte]string{admin: "operator"}, lifecycleTimeout, func(ctx context.Context, _ string, raw json.RawMessage) (any, error) {
		var in struct {
			Operation string `json:"operation"`
			Owner     string `json:"owner"`
		}
		if json.Unmarshal(raw, &in) != nil {
			return nil, ErrFenced
		}
		switch in.Operation {
		case "join":
			return nil, f.Join(ctx, in.Owner)
		case "drain":
			return nil, f.Drain(ctx, in.Owner)
		case "recover":
			return nil, f.Recover(ctx, in.Owner)
		case "rebalance":
			return nil, f.Rebalance(ctx)
		default:
			return nil, ErrFenced
		}
	})
}
func (s *Sender) Fleet(ctx context.Context, operation, owner string) error {
	// Lifecycle barriers span many individually bounded worker RPCs. Use a
	// separate transport so concurrent message deadlines remain unchanged.
	transport := s.client.Transport.(*http.Transport).Clone()
	transport.ResponseHeaderTimeout = lifecycleTimeout
	defer transport.CloseIdleConnections()
	client := *s.client
	client.Transport = transport
	client.Timeout = lifecycleTimeout
	lifecycle := &Sender{peer: s.peer, client: &client}
	return lifecycle.post(ctx, "/owner/fleet", map[string]string{"operation": operation, "owner": owner})
}

func (s *Sender) Ready(ctx context.Context) error { return s.post(ctx, "/owner/ready", struct{}{}) }
