package exchange

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/WillBeebe/comlink/internal/admission"
	"github.com/WillBeebe/comlink/internal/authority"
	"github.com/WillBeebe/comlink/internal/ownership"
	"github.com/WillBeebe/nexum/v3/circuit"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type RouteDirectory interface {
	Lookup(context.Context, string) (ownership.Route, error)
}

// Routing is immutable after startup. Home peers retain identity state while
// switch workers may be added/drained through the directory independently.
type Routing struct {
	Events    *ownership.EventFences
	Owner     string
	Directory RouteDirectory
	Homes     map[string]*ownership.Sender // issuer prefix -> home gateway
	Workers   map[string]*ownership.Sender // pre-authorized worker identity -> transport
}

func (g *Gateway) ConfigureRouting(r Routing) error {
	if g.routing != nil || g.authority == nil || !g.authority.RemoteEnabled() || r.Directory == nil || r.Events == nil || r.Owner == "" {
		return ownership.ErrFenced
	}
	r.Homes = clonePeers(r.Homes)
	r.Workers = clonePeers(r.Workers)
	g.routing = &r
	return nil
}
func clonePeers(in map[string]*ownership.Sender) map[string]*ownership.Sender {
	out := make(map[string]*ownership.Sender, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}
func (g *Gateway) routingPrincipal(ctx context.Context, r *mcp.CallToolRequest) (p authority.Principal, sub authority.Subscriber, maxCalls int, err error) {
	p, err = principal(r.Extra)
	if err != nil {
		return
	}
	err = g.authority.Use(ctx, p, func(s authority.Subscriber) error {
		g.mu.Lock()
		valid := g.acceptSessionPrincipal(r.Session.ID(), p, true)
		if valid {
			maxCalls = g.subscribers[r.Session.ID()].maxCalls
		}
		g.mu.Unlock()
		if !valid {
			return admission.ErrDenied
		}
		if maxCalls <= 0 {
			maxCalls = 1
		}
		sub = s
		return nil
	})
	return
}
func (g *Gateway) routePacket(ctx context.Context, r *mcp.CallToolRequest, packet circuit.Packet) (json.RawMessage, error) {
	p, sub, maxCalls, err := g.routingPrincipal(ctx, r)
	if err != nil {
		return nil, err
	}
	if packet.From != sub.Credential.Number || packet.Verify(sub.Credential.Owner) != nil {
		return nil, admission.ErrDenied
	}
	var req authority.PermitRequest
	if packet.Type == "dial" {
		route, err := g.routing.Directory.Lookup(ctx, ownership.CircuitPartition(packet.From))
		if err != nil {
			return nil, err
		}
		req.Route, req.Caller, req.Callee = route, packet.From, packet.To
	} else {
		req, err = g.authority.RemoteCall(ctx, p, packet.Call)
		if err != nil {
			return nil, err
		}
	}
	req.Packet, req.Credential, req.MaxCalls = packet, sub.Credential, maxCalls
	local, err := g.authority.RemotePermit(ctx, p, r.Session.ID(), req)
	if err != nil {
		return nil, fmt.Errorf("sender access unavailable: %w", err)
	}
	var remote RemoteGrant
	if len(packet.To) != 128 {
		return nil, admission.ErrDenied
	}
	peer := g.routing.Homes[packet.To[:8]]
	if peer == nil {
		return nil, ownership.ErrFenced
	}
	if err = peer.Grant(ctx, RemoteGrantRequest{Request: req, Sender: local}, &remote); err != nil {
		return nil, fmt.Errorf("recipient consent unavailable: %w", err)
	}
	worker := g.routing.Workers[req.Route.Owner]
	if worker == nil {
		return nil, ownership.ErrFenced
	}
	out, err := worker.ForwardResult(ctx, ownership.Forward{Route: req.Route, Credential: sub.Credential, Recipient: remote.Credential, Packet: packet, Permits: []ownership.Permit{local, remote.Permit}})
	if err != nil {
		return nil, fmt.Errorf("circuit owner unavailable: %w", err)
	}
	if err == nil && packet.Type == "say" && acceptedResult(out) {
		_ = g.authority.CountAcceptedMessage()
	}
	return out, err
}
func (g *Gateway) routePresence(ctx context.Context, r *mcp.CallToolRequest, number string) (json.RawMessage, error) {
	if _, _, _, err := g.routingPrincipal(ctx, r); err != nil {
		return nil, err
	}
	if len(number) != 128 {
		return nil, admission.ErrDenied
	}
	home := g.routing.Homes[number[:8]]
	if home == nil {
		return nil, ownership.ErrFenced
	}
	var out json.RawMessage
	err := home.Exchange(ctx, "/owner/presence", map[string]string{"number": number}, &out)
	return out, err
}

type RemoteEvent struct {
	Endpoint RemoteEndpoint  `json:"endpoint"`
	Event    json.RawMessage `json:"event"`
}

// privateRequest validates the peer and bounds every body and response lifetime.
func privateRequest(w http.ResponseWriter, q *http.Request, path string, peers map[[32]byte]string, out any) (string, bool) {
	w.Header().Set("Cache-Control", "no-store")
	if q.Method != "POST" || q.URL.Path != path || q.URL.RawQuery != "" || q.TLS == nil || q.TLS.Version < tls.VersionTLS13 || len(q.TLS.VerifiedChains) == 0 || len(q.TLS.PeerCertificates) == 0 {
		return "", false
	}
	owner, ok := peers[sha256.Sum256(q.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo)]
	if !ok {
		return "", false
	}
	if http.NewResponseController(w).SetReadDeadline(time.Now().Add(5*time.Second)) != nil {
		return "", false
	}
	q.Body = http.MaxBytesReader(w, q.Body, 240000)
	defer q.Body.Close()
	d := json.NewDecoder(q.Body)
	d.DisallowUnknownFields()
	return owner, d.Decode(out) == nil && d.Decode(new(any)) == io.EOF
}
func (g *Gateway) RemotePresenceHandler(peers map[[32]byte]string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		var in struct {
			Number string `json:"number"`
		}
		if _, ok := privateRequest(w, q, "/owner/presence", peers, &in); !ok {
			http.Error(w, "presence refused", 403)
			return
		}
		sub, err := g.authority.LookupPeer(q.Context(), in.Number)
		if err != nil {
			http.Error(w, "presence refused", 403)
			return
		}
		g.mu.Lock()
		online := false
		for _, s := range g.subscribers {
			if s.registered && s.principal.SubscriberID == sub.ID && time.Now().Before(s.principal.ExpiresAt) {
				online = true
				break
			}
		}
		g.mu.Unlock()
		raw, err := json.Marshal(map[string]any{"online": online, "credential": sub.Credential})
		if err != nil {
			http.Error(w, "presence unavailable", http.StatusInternalServerError)
			return
		}
		out, e := g.withIntroduction(raw, in.Number)
		if e != nil {
			http.Error(w, "presence unavailable", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(out)
	})
}
func (g *Gateway) RemoteEventHandler(peers map[[32]byte]string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		var in RemoteEvent
		source, ok := privateRequest(w, q, "/owner/event", peers, &in)
		if !ok || g.routing == nil || in.Endpoint.Owner != g.routing.Owner {
			http.Error(w, "event refused", 403)
			return
		}
		err := g.routing.Events.Use(q.Context(), in.Endpoint.Route, func(context.Context) error {
			ep := in.Endpoint
			guard := &g.remoteEvents[remoteIndex(ep.Number)]
			guard.RLock()
			defer guard.RUnlock()
			var event struct {
				Type   string         `json:"type"`
				Call   string         `json:"call"`
				Packet circuit.Packet `json:"packet"`
			}
			if json.Unmarshal(in.Event, &event) != nil {
				http.Error(w, "event refused", 403)
				return nil
			}
			callID := event.Packet.Call
			if event.Type == "closed" {
				callID = event.Call
			}
			if callID == "" || (event.Type != "closed" && event.Packet.To != ep.Number) {
				http.Error(w, "event refused", 403)
				return nil
			}
			if _, active := ep.Calls[callID]; !active {
				http.Error(w, "event refused", 403)
				return nil
			}
			claim := ownership.Closure{Route: ep.Route, Number: ep.Number, Call: callID, Generation: ep.Generation}
			if !g.authority.AcceptRemoteEvent(source, claim) {
				w.WriteHeader(http.StatusNoContent) // stale generation/call is discarded
				return nil
			}
			g.mu.Lock()
			var target *subscriber
			for _, s := range g.subscribers {
				if s.registered && s.principal.Generation == ep.Generation && time.Now().Before(s.principal.ExpiresAt) {
					// Credential number is resolved from the authenticated reservation's endpoint.
					if s.number == ep.Number {
						target = s
						break
					}
				}
			}
			g.mu.Unlock()
			ctx, cancel := context.WithTimeout(q.Context(), 5*time.Second)
			defer cancel()
			if target == nil {
				w.WriteHeader(http.StatusNoContent) // stale generation/call is discarded
				return nil
			}
			err := target.session.Log(ctx, &mcp.LoggingMessageParams{Level: "info", Logger: "comlink.events", Data: in.Event})
			if err == nil && event.Type == "closed" {
				err = g.authority.CloseRemoteReservation(ctx, source, claim)
			}
			if err != nil {
				http.Error(w, "event delivery failed", 503)
				return nil
			}
			w.WriteHeader(204)
			return nil
		})
		if err != nil {
			http.Error(w, "event epoch fenced", http.StatusConflict)
		}

	})
}

// ForwardEvents completes delivery at the home gateway before acknowledging the
// switch event. Home invalidation waits on remoteEvents after fencing workers.
func ForwardEvents(homes map[string]*ownership.Sender) func(context.Context, RemoteEndpoint, json.RawMessage) error {
	return func(ctx context.Context, ep RemoteEndpoint, event json.RawMessage) error {
		if len(ep.Number) != 128 {
			return errors.New("invalid endpoint")
		}
		home := homes[ep.Number[:8]]
		if home == nil {
			return ownership.ErrFenced
		}
		return home.Exchange(ctx, "/owner/event", RemoteEvent{ep, event}, nil)
	}
}
