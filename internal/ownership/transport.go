package ownership

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/WillBeebe/nexum/v3/circuit"
)

const maxFrame = 240000

// Forward preserves the original signed endpoint packet. Service authentication
// cannot replace endpoint signature, session, policy or circuit-state checks.
type Forward struct {
	Recipient  circuit.Credential `json:"recipient"`
	Permits    []Permit           `json:"permits"`
	Route      Route              `json:"route"`
	Credential circuit.Credential `json:"credential"`
	Packet     circuit.Packet     `json:"packet"`
}

type Peer struct {
	Owner string
	URL   string
	// SHA256 of the peer leaf's SubjectPublicKeyInfo, in addition to CA and
	// hostname verification. Bind each owner to its independently managed key.
	SPKI [32]byte
}

type Receiver struct {
	Process        func(context.Context, string, Forward) (json.RawMessage, error)
	Authorizations *Authorizations
	Owner          string
	Fences         *Fences
	Roots          map[string]string
	Peers          map[[32]byte]string
	// Consume must verify the authenticated source's authority for this session,
	// both endpoint generations/policies and circuit ownership/order. Complete
	// delivery or discard it before returning; no detached enqueue is allowed.
	Consume func(context.Context, string, Forward) error
}

// Handler exposes only ciphertext forwarding. It has no activation or fencing
// endpoint. Mount only on a private listener requiring verified mutual TLS.
func (r Receiver) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		deny := func(code int) { http.Error(w, "owner forwarding refused", code) }
		if q.Method != "POST" || q.URL.Path != "/owner/forward" || q.URL.RawQuery != "" {
			deny(http.StatusNotFound)
			return
		}
		if r.Fences == nil || r.Authorizations == nil || (r.Consume == nil && r.Process == nil) || q.TLS == nil || q.TLS.Version < tls.VersionTLS13 || len(q.TLS.VerifiedChains) == 0 || len(q.TLS.PeerCertificates) == 0 {
			deny(http.StatusForbidden)
			return
		}
		source, ok := r.Peers[sha256.Sum256(q.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo)]
		if !ok || !validID.MatchString(source) {
			deny(http.StatusForbidden)
			return
		}
		// Bound authenticated peers that stall in the middle of a request body.
		// Listener TLS-handshake/header limits remain the operator's obligation.
		if http.NewResponseController(w).SetReadDeadline(time.Now().Add(5*time.Second)) != nil {
			deny(http.StatusServiceUnavailable)
			return
		}
		q.Body = http.MaxBytesReader(w, q.Body, maxFrame)
		defer q.Body.Close()
		var in Forward
		decoder := json.NewDecoder(q.Body)
		decoder.DisallowUnknownFields()
		if decoder.Decode(&in) != nil || decoder.Decode(new(any)) != io.EOF || in.Route.Owner != r.Owner || !in.Route.valid() || in.Credential.Admitted(r.Roots) != nil || in.Packet.From != in.Credential.Number || in.Packet.Verify(in.Credential.Owner) != nil {
			deny(http.StatusBadRequest)
			return
		}
		ctx, cancel := context.WithTimeout(q.Context(), 5*time.Second)
		defer cancel()
		var out json.RawMessage
		err := r.Fences.Use(ctx, in.Route, func(ctx context.Context) error {
			return r.Authorizations.Use(ctx, source, in, func(ctx context.Context) error {
				if r.Process != nil {
					var e error
					out, e = r.Process(ctx, source, in)
					return e
				}
				return r.Consume(ctx, source, in)
			})
		})
		switch {
		case err == nil:
			if r.Process != nil {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(out)
			} else {
				w.WriteHeader(http.StatusNoContent)
			}
		case errors.Is(err, ErrFenced):
			deny(http.StatusConflict)
		case errors.Is(err, ErrCapacity):
			deny(http.StatusTooManyRequests)
		default:
			deny(http.StatusForbidden)
		}
	})
}

// Sender sends once to a resolved owner. It does not retry ambiguous delivery,
// follow redirects or choose another owner when a route is stale.
type Sender struct {
	client *http.Client
	peer   Peer
}

func NewSender(peer Peer, config *tls.Config) (*Sender, error) {
	u, err := url.Parse(peer.URL)
	if err != nil || !validID.MatchString(peer.Owner) || u.Scheme != "https" || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || config == nil || config.InsecureSkipVerify || len(config.Certificates) == 0 || peer.SPKI == ([32]byte{}) {
		return nil, ErrFenced
	}
	cfg := config.Clone()
	cfg.MinVersion = tls.VersionTLS13
	prior := cfg.VerifyConnection
	cfg.VerifyConnection = func(c tls.ConnectionState) error {
		if len(c.VerifiedChains) == 0 || len(c.PeerCertificates) == 0 || sha256.Sum256(c.PeerCertificates[0].RawSubjectPublicKeyInfo) != peer.SPKI {
			return ErrFenced
		}
		if prior != nil {
			return prior(c)
		}
		return nil
	}
	transport := &http.Transport{TLSClientConfig: cfg, MaxConnsPerHost: 128, MaxIdleConnsPerHost: 32, IdleConnTimeout: 30 * time.Second, ResponseHeaderTimeout: 5 * time.Second}
	return &Sender{peer: peer, client: &http.Client{Transport: transport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return ErrFenced }}}, nil
}
func (s *Sender) Close() { s.client.CloseIdleConnections() }
func (s *Sender) Send(ctx context.Context, in Forward) error {
	if !in.Route.valid() || in.Route.Owner != s.peer.Owner {
		return ErrFenced
	}
	return s.post(ctx, "/owner/forward", in)
}

func (s *Sender) post(ctx context.Context, path string, in any) error {
	return s.rpc(ctx, path, in, nil)
}

// Grant requests a recipient permit from a pinned home gateway.
func (s *Sender) Grant(ctx context.Context, in, out any) error {
	if out == nil {
		return ErrFenced
	}
	return s.rpc(ctx, "/owner/permit", in, out)
}

func (s *Sender) rpc(ctx context.Context, path string, in, out any) error {
	raw, err := json.Marshal(in)
	if err != nil {
		return err
	}
	if len(raw) > maxFrame {
		return ErrCapacity
	}
	u, _ := url.Parse(s.peer.URL)
	u.Path = path
	req, err := http.NewRequestWithContext(ctx, "POST", u.String(), bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	response, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if out != nil && response.StatusCode == http.StatusOK {
		raw, err := io.ReadAll(io.LimitReader(response.Body, 16385))
		if err != nil {
			return err
		}
		if len(raw) > 16384 {
			return ErrCapacity
		}
		return json.Unmarshal(raw, out)
	}
	// Even an unexpected peer response is bounded and never recorded as speech.
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 1024))
	switch response.StatusCode {
	case http.StatusNoContent:
		if out != nil {
			return ErrFenced
		}
		return nil
	case http.StatusConflict:
		return ErrFenced
	case http.StatusTooManyRequests:
		return ErrCapacity
	default:
		return errors.New("owner forwarding refused")
	}
}

// ForwardResult returns the OTP transition result to the original MCP caller.
// It never retries an ambiguous packet delivery.
func (s *Sender) ForwardResult(ctx context.Context, in Forward) (json.RawMessage, error) {
	if !in.Route.valid() || in.Route.Owner != s.peer.Owner {
		return nil, ErrFenced
	}
	var out json.RawMessage
	err := s.rpc(ctx, "/owner/forward", in, &out)
	return out, err
}

// Exchange performs a bounded private RPC over this pinned connection.
func (s *Sender) Exchange(ctx context.Context, path string, in, out any) error {
	switch path {
	case "/owner/event", "/owner/presence", "/owner/status":
		return s.rpc(ctx, path, in, out)
	}
	return ErrFenced
}
