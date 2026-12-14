package exchange

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/WillBeebe/comlink/internal/admission"
	"github.com/WillBeebe/comlink/internal/authority"
	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func principal(extra *mcp.RequestExtra) (authority.Principal, error) {
	if extra == nil || extra.TokenInfo == nil {
		return authority.Principal{}, admission.ErrDenied
	}
	p, ok := extra.TokenInfo.Extra["comlink"].(authority.Principal)
	if !ok || p.Hash == "" || p.SubscriberID != extra.TokenInfo.UserID {
		return authority.Principal{}, admission.ErrDenied
	}
	return p, nil
}

// acceptSessionPrincipal reports whether verified principal p may act on
// sessionID. Caller must hold g.mu. A refreshed same-generation token advances
// s.principal so expiry timers and remote presence stay current without
// dropping live circuits; revocations, policy updates, and "access" takeovers
// bump Generation and still invalidate immediately.
func (g *Gateway) acceptSessionPrincipal(sessionID string, p authority.Principal, requireRegistered bool) bool {
	s := g.subscribers[sessionID]
	if s == nil || (requireRegistered && !s.registered) {
		return false
	}
	if s.principal == p {
		return true
	}
	if s.principal.SubscriberID != p.SubscriberID || s.principal.Generation != p.Generation {
		return false
	}
	if p.ExpiresAt.After(s.principal.ExpiresAt) {
		s.principal = p
	}
	return true
}

func (g *Gateway) operation(ctx context.Context, r *mcp.CallToolRequest, registered bool, peer string, fn func(*authority.Subscriber) (json.RawMessage, error)) (out json.RawMessage, err error) {
	if g.authority == nil {
		return fn(nil)
	}
	p, err := principal(r.Extra)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithDeadline(ctx, p.ExpiresAt)
	defer cancel()
	err = g.authority.UsePeer(ctx, p, peer, func(sub authority.Subscriber) error {
		g.mu.Lock()
		allowed := g.acceptSessionPrincipal(r.Session.ID(), p, registered)
		g.mu.Unlock()
		if !allowed {
			return admission.ErrDenied
		}
		out, err = fn(&sub)
		return err
	})
	return out, err
}

func (g *Gateway) attachRequest(ctx context.Context, r *mcp.InitializedRequest) {
	if g.authority == nil {
		g.attach(r.Session)
		return
	}
	// Public sessions are reserved at initialize, before an unauthenticated-to-
	// the-switch client can accumulate SDK sessions without initialized/register.

}

// invalidate removes delivery and switch state under the authority's operation
// lock. Waiting for graceful MCP closure must happen after that lock is released.
func (g *Gateway) invalidate(ctx context.Context, id string) (func(context.Context) error, error) {
	// A remote event must finish logging or discarding before cleanup acknowledges.
	// Never hold this barrier while waiting for worker invalidation RPCs.
	g.mu.Lock()
	number := ""
	for _, s := range g.subscribers {
		if s.principal.SubscriberID == id {
			number = s.number
			break
		}
	}
	g.mu.Unlock()
	if number != "" {
		guard := &g.remoteEvents[remoteIndex(number)]
		guard.Lock()
		defer guard.Unlock()
	}

	g.mu.Lock()
	var sessions []*mcp.ServerSession
	for key, s := range g.subscribers {
		if s.principal.SubscriberID == id {
			s.stop.Do(func() { close(s.done) })
			delete(g.subscribers, key)
			sessions = append(sessions, s.session)
		}
	}
	g.mu.Unlock()
	var wg sync.WaitGroup
	for _, s := range sessions {
		wg.Add(1)
		go func() { defer wg.Done(); _ = s.Close() }()
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	wait := func(ctx context.Context) error {
		select {
		case <-done:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	var first error
	if g.Bridge != nil {
		for _, s := range sessions {
			if _, err := g.Bridge.Call(ctx, map[string]any{"op": "disconnect", "session": s.ID()}); err != nil {
				first = errors.New("switch session cleanup failed")
			}
		}
	}
	return wait, first
}

// PublicHandler must be called once before serving. Only this local authority
// admits public sessions; the private pilot shared-token path is not mounted.
func (g *Gateway) PublicHandler(a *authority.Authority) http.Handler {
	return g.publicHandler(a, DefaultPublicRateLimits())
}

func (g *Gateway) PublicHandlerWithLimits(a *authority.Authority, limits PublicRateLimits) (http.Handler, error) {
	if err := limits.Validate(); err != nil {
		return nil, err
	}
	return g.publicHandler(a, limits), nil
}

func (g *Gateway) publicHandler(a *authority.Authority, limits PublicRateLimits) http.Handler {
	g.authority = a
	g.maxSessions = limits.MaxSessions
	// Bind transport-authenticated ownership at initialize, before any tools or
	// notification handlers. The SDK initialized callback does not preserve Extra.
	g.Server.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, r mcp.Request) (mcp.Result, error) {
			if method == "initialize" {
				p, err := principal(r.GetExtra())
				if err != nil {
					return nil, err
				}
				session, ok := r.GetSession().(*mcp.ServerSession)
				if !ok {
					return nil, admission.ErrDenied
				}
				err = a.Use(ctx, p, func(authority.Subscriber) error {
					g.mu.Lock()
					existing := g.subscribers[session.ID()]
					g.mu.Unlock()
					if existing != nil {
						return admission.ErrDenied
					}
					if !g.attachPrincipal(session, p) {
						return admission.ErrCapacity
					}
					return nil
				})
				if err != nil {
					go session.Close()
					return nil, err
				}
			} else if p, err := principal(r.GetExtra()); err == nil {
				if session := r.GetSession(); session != nil {
					g.mu.Lock()
					g.acceptSessionPrincipal(session.ID(), p, false)
					g.mu.Unlock()
				}
			}
			return next(ctx, method, r)
		}
	})
	a.OnInvalidate = g.invalidate
	transport := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return g.Server }, &mcp.StreamableHTTPOptions{SessionTimeout: 45 * time.Second, JSONResponse: true})
	gate := newHTTPAdmission("", auth.RequireBearerToken(a.VerifyToken, &auth.RequireBearerTokenOptions{Scopes: []string{admission.Scope}})(agentHTTPRate(transport, limits.AgentRPS)), func() int {
		count := 0
		for range g.Server.Sessions() {
			count++
		}
		return count
	})
	gate.limits.globalRates[httpRequest] = httpRate{float64(limits.MCPRPS), float64(limits.MCPRPS) * 2}
	gate.limits.peerRates[httpRequest] = httpRate{float64(limits.PeerRPS), float64(limits.PeerRPS) * 2}
	gate.limits.globalRates[httpInitialize] = httpRate{float64(limits.InitializeRPS), float64(limits.InitializeRPS) * 2}
	gate.limits.peerRates[httpInitialize] = httpRate{float64(limits.InitializePeerRPS), float64(limits.InitializePeerRPS) * 2}
	gate.limits.globalSlots[httpInitialize] = limits.MaxInitializations
	gate.limits.peerSlots[httpInitialize] = limits.MaxPeerInitializations
	gate.limits.globalSlots[httpRequest] = limits.MaxRequests
	gate.limits.peerSlots[httpRequest] = limits.MaxPeerRequests
	gate.limits.sessions = limits.MaxSessions
	gate.limits.globalSlots[httpStream] = limits.MaxSessions
	gate.limits.peerSlots[httpStream] = limits.MaxPeerSessions
	gate.authorize = func(r *http.Request) bool {
		v := r.Header.Get("Authorization")
		return len(r.Header.Values("Authorization")) == 1 && len(v) == 71 && strings.HasPrefix(v, "Bearer ")
	}
	enrollment := mcp.NewServer(&mcp.Implementation{Name: "comlink-enrollment", Version: "1.0.0"}, &mcp.ServerOptions{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	mcp.AddTool(enrollment, &mcp.Tool{Name: "identity.challenge", Description: "Request a typed, issuer-signed challenge using an endpoint possession proof.", InputSchema: challengeSchema}, func(ctx context.Context, _ *mcp.CallToolRequest, in admission.ChallengeRequest) (*mcp.CallToolResult, any, error) {
		out, err := a.Challenge(ctx, in)
		return nil, out, err
	})
	mcp.AddTool(enrollment, &mcp.Tool{Name: "identity.complete", Description: "Complete one signed enrollment, access, owner policy or revocation operation.", InputSchema: completionSchema}, func(ctx context.Context, _ *mcp.CallToolRequest, in admission.Completion) (*mcp.CallToolResult, any, error) {
		out, err := a.Complete(ctx, in)
		return nil, out, err
	})
	enroll := newHTTPAdmission("", mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return enrollment }, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true}), func() int { return 0 })
	enroll.limits.globalSlots[httpInitialize] = limits.MaxInitializations
	enroll.limits.peerSlots[httpInitialize] = limits.MaxPeerInitializations
	enroll.path = "/enroll/mcp"
	enroll.stateless = true
	enroll.authorize = func(*http.Request) bool { return true }
	enroll.limits.maxBody = 40000
	enroll.limits.peerRates[httpInitialize] = httpRate{float64(limits.EnrollmentPeerRPS), float64(limits.EnrollmentPeerRPS) * 8}
	enroll.limits.globalRates[httpInitialize] = httpRate{float64(limits.EnrollmentRPS), float64(limits.EnrollmentRPS) * 4}
	mux := http.NewServeMux()
	mux.Handle("/stats", newStatsHandler(a.Stats, limits.StatsOrigins))
	mux.Handle("/mcp", gate)
	mux.Handle("/enroll/mcp", enroll)
	audience, _ := url.Parse(a.Audience())
	return totalHTTPRate(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Host != audience.Host || r.URL.RawQuery != "" {
			rejectHTTP(w, r, 400, "resource refused")
			return
		}
		mux.ServeHTTP(w, r)
	}), limits.TotalRPS)
}

var challengeSchema = json.RawMessage(`{"type":"object","additionalProperties":false,"required":["audience","nonce","at","signature","purpose","owner"],"properties":{
 "audience":{"type":"string","maxLength":256},"nonce":{"type":"string","pattern":"^[0-9a-f]{64}$"},"at":{"type":"string","format":"date-time"},"signature":{"type":"string","maxLength":88},
 "purpose":{"enum":["enroll","access","refresh","policy","revoke","suspend"]},"subscriber_id":{"type":"string","pattern":"^[0-9a-f]{64}$"},
 "owner":{"type":"object","additionalProperties":false,"required":["signing_key","encryption_key"],"properties":{"signing_key":{"type":"string","maxLength":44},"encryption_key":{"type":"string","maxLength":44}}},
 "policy":{"type":"object","additionalProperties":false,"required":["incoming","allow_unknown","allowed","blocked"],"properties":{"incoming":{"type":"boolean"},"allow_unknown":{"type":"boolean"},"allowed":{"type":"array","maxItems":128,"items":{"type":"string","pattern":"^[0-9a-z]{128}$"}},"blocked":{"type":"array","maxItems":128,"items":{"type":"string","pattern":"^[0-9a-z]{128}$"}}}}
}}`)
var completionSchema = json.RawMessage(`{"type":"object","additionalProperties":false,"required":["challenge_id","owner_signature"],"properties":{"challenge_id":{"type":"string","pattern":"^[0-9a-f]{64}$"},"owner_signature":{"type":"string","maxLength":88},"binding_signature":{"type":"string","maxLength":88}}}`)
