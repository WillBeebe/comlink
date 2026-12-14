package exchange

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"time"

	"github.com/WillBeebe/comlink/internal/admission"
	"github.com/WillBeebe/comlink/internal/authority"
	"github.com/WillBeebe/comlink/internal/ownership"
	"github.com/WillBeebe/nexum/v3/circuit"
)

type RemoteGrant struct {
	Permit     ownership.Permit   `json:"permit"`
	Credential circuit.Credential `json:"credential"`
}
type RemoteGrantRequest struct {
	Request authority.PermitRequest `json:"request"`
	Sender  ownership.Permit        `json:"sender"`
}

// RemotePermitForConnected is an internal gateway adapter. The outbound MCP
// handler must already have authenticated the sender; the private permit RPC
// below may only request the OTHER, locally connected endpoint's grant.
func (g *Gateway) RemotePermitForConnected(ctx context.Context, number string, in authority.PermitRequest) (RemoteGrant, error) {
	if g.authority == nil {
		return RemoteGrant{}, admission.ErrDenied
	}
	sub, err := g.authority.LookupPeer(ctx, number)
	if err != nil {
		return RemoteGrant{}, err
	}
	g.mu.Lock()
	var session string
	var p authority.Principal
	var maxCalls int
	for id, s := range g.subscribers {
		if s.registered && s.principal.SubscriberID == sub.ID {
			session = id
			p = s.principal
			maxCalls = s.maxCalls
			break
		}
	}
	g.mu.Unlock()
	if session == "" {
		return RemoteGrant{}, admission.ErrDenied
	}
	if maxCalls <= 0 {
		maxCalls = 1
	}
	in.MaxCalls = maxCalls
	permit, err := g.authority.RemotePermit(ctx, p, session, in)
	return RemoteGrant{Permit: permit, Credential: sub.Credential}, err
}

// RemoteGrantHandler requires a sender grant from the authenticated source
// owner. It cannot mint a sender grant on behalf of a remote requestor.
func (g *Gateway) RemoteGrantHandler(peers map[[32]byte]string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		deny := func() { http.Error(w, "remote consent refused", http.StatusForbidden) }
		if g.authority == nil || q.Method != "POST" || q.URL.Path != "/owner/permit" || q.URL.RawQuery != "" || q.TLS == nil || q.TLS.Version < tls.VersionTLS13 || len(q.TLS.VerifiedChains) == 0 || len(q.TLS.PeerCertificates) == 0 {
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
		q.Body = http.MaxBytesReader(w, q.Body, 240000)
		defer q.Body.Close()
		d := json.NewDecoder(q.Body)
		d.DisallowUnknownFields()
		var in RemoteGrantRequest
		if d.Decode(&in) != nil || d.Decode(new(any)) != io.EOF {
			deny()
			return
		}
		ctx, cancel := context.WithTimeout(q.Context(), 5*time.Second)
		defer cancel()
		if g.authority.VerifyRemoteSender(ctx, owner, in.Request, in.Sender) != nil {
			deny()
			return
		}
		out, err := g.RemotePermitForConnected(ctx, in.Request.Packet.To, in.Request)
		if err != nil {
			deny()
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out)
	})
}

// RemoteClosedHandler is called only after the owning OTP actor has closed.
// It releases the matching home reservation without reviving any generation.
func (g *Gateway) RemoteClosedHandler(peers map[[32]byte]string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		deny := func() { http.Error(w, "remote closure refused", http.StatusForbidden) }
		if g.authority == nil || q.Method != "POST" || q.URL.Path != "/owner/closed" || q.URL.RawQuery != "" || q.TLS == nil || q.TLS.Version < tls.VersionTLS13 || len(q.TLS.VerifiedChains) == 0 || len(q.TLS.PeerCertificates) == 0 {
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
		d := json.NewDecoder(q.Body)
		d.DisallowUnknownFields()
		var in ownership.Closure
		if d.Decode(&in) != nil || d.Decode(new(any)) != io.EOF || g.authority.CloseRemoteReservation(q.Context(), owner, in) != nil {
			deny()
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
}
