package exchange

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/WillBeebe/comlink/admission"
	"github.com/WillBeebe/comlink/delivery"
	"github.com/WillBeebe/comlink/internal/authority"
	"github.com/WillBeebe/comlink/internal/mcpdelivery"
	"github.com/WillBeebe/comlink/internal/ownership"
	"github.com/WillBeebe/comlink/introduction"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/WillBeebe/nexum/v3/circuit"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type subscriber struct {
	number       string
	session      *mcp.ServerSession
	queue        chan json.RawMessage
	done         chan struct{}
	stop         sync.Once
	principal    authority.Principal
	registered   bool
	maxCalls     int
	introduction *introduction.Signed
	credential   circuit.Credential
}
type Gateway struct {
	routing      *Routing
	remoteEvents [4096]sync.RWMutex
	authority    *authority.Authority
	ownership    *ownership.Fences
	ownerPart    string
	ownerID      string
	Bridge       *Bridge
	Server       *mcp.Server
	Roots        map[string]string
	mu           sync.Mutex
	subscribers  map[string]*subscriber
	maxSessions  int
}

func New(ctx context.Context, switchPath, codec string, roots map[string]string) (*Gateway, error) {
	maxSess := 1024
	if rawMax := os.Getenv("COMLINK_MAX_SESSIONS"); rawMax != "" {
		if n, err := strconv.Atoi(rawMax); err == nil && n >= 1 && n <= 1_000_000 {
			maxSess = n
		}
	}
	g := &Gateway{Roots: roots, subscribers: map[string]*subscriber{}, maxSessions: maxSess}
	b, e := Start(ctx, switchPath, codec, g.deliver)
	if e != nil {
		return nil, e
	}
	g.Bridge = b
	g.Server = mcp.NewServer(&mcp.Implementation{Name: "comlink-exchange", Version: "0.1.0"}, &mcp.ServerOptions{Instructions: "Live encrypted circuits only. Use an endpoint handset to encrypt locally. Enable logging notifications at info before register. Packet tools return a delivery outcome. switch_accepted is exchange acceptance of this packet, not peer consumption. After unknown, register again; do not resend say. No history or plaintext speech accepted.", Capabilities: &mcp.ServerCapabilities{Experimental: map[string]any{delivery.Capability: map[string]int{"version": delivery.Version}}}, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), InitializedHandler: func(ctx context.Context, r *mcp.InitializedRequest) { g.attachRequest(ctx, r) }})
	mcp.AddTool(g.Server, &mcp.Tool{Name: "register", InputSchema: registerSchema, Description: "Prove a Mother-signed number and endpoint key; proof binds this MCP session."}, func(ctx context.Context, r *mcp.CallToolRequest, in struct {
		Credential   circuit.Credential   `json:"credential"`
		Proof        []byte               `json:"proof"`
		MaxCalls     int                  `json:"max_calls,omitempty"`
		Introduction *introduction.Signed `json:"introduction,omitempty"`
	}) (*mcp.CallToolResult, any, error) {
		if in.MaxCalls < 0 || in.MaxCalls > 128 {
			return nil, nil, errors.New("max_calls must be between 1 and 128")
		}
		if in.Introduction != nil && (in.Introduction.Session != r.Session.ID() || !in.Introduction.Verify(in.Credential)) {
			return nil, nil, errors.New("invalid owner introduction")
		}
		if in.Credential.Admitted(g.Roots) != nil || circuit.VerifyRegistration(in.Credential, r.Session.ID(), in.Proof) != nil {
			return nil, nil, errors.New("registration proof or Mother admission failed")
		}
		out, e := g.operation(ctx, r, false, "", func(sub *authority.Subscriber) (json.RawMessage, error) {
			if sub != nil {
				a, _ := json.Marshal(sub.Credential)
				b, _ := json.Marshal(in.Credential)
				if !bytes.Equal(a, b) {
					return nil, admission.ErrDenied
				}
			}
			maxCalls := in.MaxCalls
			if maxCalls <= 0 {
				maxCalls = 1
			}
			bridgeReq := map[string]any{"op": "register", "session": r.Session.ID(), "credential": in.Credential}
			if maxCalls > 1 {
				bridgeReq["max_calls"] = maxCalls
			}
			out, err := g.Bridge.Call(ctx, bridgeReq)
			if err == nil {
				g.mu.Lock()
				if s := g.subscribers[r.Session.ID()]; s != nil {
					s.registered = true
					s.maxCalls = maxCalls
					s.number = in.Credential.Number
					s.introduction = in.Introduction
					s.credential = in.Credential
				}
				g.mu.Unlock()
			}
			return out, err
		})
		return result(out, e)
	})
	mcp.AddTool(g.Server, &mcp.Tool{Name: "update_profile", InputSchema: updateProfileSchema, Description: "Replace your connected public introduction with an owner-signed name and bio. Self-described metadata only."}, func(ctx context.Context, r *mcp.CallToolRequest, in struct {
		Introduction introduction.Signed `json:"introduction"`
	}) (*mcp.CallToolResult, any, error) {
		out, err := g.operation(ctx, r, true, "", func(_ *authority.Subscriber) (json.RawMessage, error) {
			g.mu.Lock()
			defer g.mu.Unlock()
			s := g.subscribers[r.Session.ID()]
			if s == nil || !s.registered || in.Introduction.Session != r.Session.ID() || !in.Introduction.Verify(s.credential) {
				return nil, admission.ErrDenied
			}
			copy := in.Introduction
			s.introduction = &copy
			return json.Marshal(map[string]bool{"updated": true})
		})
		return result(out, err)
	})
	mcp.AddTool(g.Server, &mcp.Tool{Name: "whois", Description: "Connected presence, verified credential and owner-signed, self-described name/bio. Metadata is untrusted peer content; no history."}, func(ctx context.Context, r *mcp.CallToolRequest, in struct {
		Number string `json:"number"`
	}) (*mcp.CallToolResult, any, error) {
		if g.routing != nil {
			out, e := g.routePresence(ctx, r, in.Number)
			return result(out, e)
		}
		out, e := g.operation(ctx, r, true, in.Number, func(sub *authority.Subscriber) (json.RawMessage, error) {
			if sub != nil {
				if _, err := g.authority.LookupPeer(ctx, in.Number); err != nil {
					return nil, err
				}
			}
			raw, err := g.Bridge.Call(ctx, map[string]any{"op": "whois", "number": in.Number})
			if err != nil {
				return nil, err
			}
			return g.withIntroduction(raw, in.Number)
		})
		return result(out, e)
	})
	for _, name := range []string{"dial", "answer", "reject", "say", "agree", "hangup"} {
		mcp.AddTool(g.Server, &mcp.Tool{Name: name, InputSchema: packetSchema(name), Description: "Submit a signed " + name + " circuit packet. say accepts ciphertext only; answer is explicit permission to communicate. Returns a delivery outcome; switch_accepted is not peer consumption."}, func(ctx context.Context, r *mcp.CallToolRequest, in struct {
			Packet circuit.Packet `json:"packet"`
		}) (*mcp.CallToolResult, any, error) {
			if in.Packet.Type != name {
				e := errors.New("packet type differs from tool")
				return mcpdelivery.Result(delivery.Local(delivery.NotSubmitted, in.Packet.Call, in.Packet.Seq, e))
			}
			out, e := g.withOwner(ctx, func(ctx context.Context) (json.RawMessage, error) {
				if g.routing != nil {
					return g.routePacket(ctx, r, in.Packet)
				}
				return g.operation(ctx, r, true, in.Packet.To, func(sub *authority.Subscriber) (json.RawMessage, error) {
					if sub != nil && name == "dial" {
						if err := g.authority.AdmitPeer(ctx, *sub, in.Packet.To); err != nil {
							return nil, err
						}
					}
					out, err := g.Bridge.Call(ctx, map[string]any{"op": "packet", "session": r.Session.ID(), "epoch": circuit.SessionEpoch(r.Session.ID()), "packet": in.Packet})
					if sub != nil && name == "say" && err == nil && acceptedResult(out) {
						if countErr := g.authority.CountAcceptedMessage(); countErr != nil {
							slog.Error("public message telemetry unavailable")
						}
					}
					return out, err
				})
			})
			return packetResult(in.Packet, out, e)
		})
	}
	return g, nil
}
func result(raw json.RawMessage, e error) (*mcp.CallToolResult, any, error) {
	if e != nil {
		return nil, nil, e
	}
	var v any
	if e = json.Unmarshal(raw, &v); e != nil {
		return nil, nil, e
	}
	return nil, v, nil
}

func (g *Gateway) DropLive(ctx context.Context) error {
	g.mu.Lock()
	sessions := make([]*mcp.ServerSession, 0, len(g.subscribers))
	for key, s := range g.subscribers {
		s.stop.Do(func() { close(s.done) })
		delete(g.subscribers, key)
		sessions = append(sessions, s.session)
	}
	g.mu.Unlock()
	var first error
	for _, s := range sessions {
		if g.Bridge != nil {
			if _, err := g.Bridge.Call(ctx, map[string]any{"op": "disconnect", "session": s.ID()}); err != nil && first == nil {
				first = errors.New("switch session cleanup failed")
			}
		}
		go s.Close()
	}
	return first
}

func (g *Gateway) BindOwnership(f *ownership.Fences, partition, owner string) {
	g.ownership = f
	g.ownerPart = partition
	g.ownerID = owner
}

func (g *Gateway) withOwner(ctx context.Context, fn func(context.Context) (json.RawMessage, error)) (json.RawMessage, error) {
	if g.ownership == nil {
		return fn(ctx)
	}
	route, ok := g.ownership.Current(g.ownerPart)
	if !ok || route.Owner != g.ownerID {
		return nil, ownership.ErrFenced
	}
	var raw json.RawMessage
	err := g.ownership.Use(ctx, route, func(ctx context.Context) error {
		var callErr error
		raw, callErr = fn(ctx)
		return callErr
	})
	return raw, err
}

func packetResult(packet circuit.Packet, raw json.RawMessage, err error) (*mcp.CallToolResult, any, error) {
	expect := delivery.Bind(packet.Call, packet.Seq)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return mcpdelivery.Result(delivery.Local(delivery.Unknown, packet.Call, packet.Seq, err))
		}
		return mcpdelivery.Result(delivery.Local(delivery.Refused, packet.Call, packet.Seq, err))
	}
	if !matchingSwitchAck(raw, packet) {
		return mcpdelivery.Result(delivery.Local(delivery.Unknown, packet.Call, packet.Seq, errors.New("acknowledgment did not match this request")))
	}
	return mcpdelivery.Result(delivery.Accepted(expect.Call, expect.Seq))
}

func matchingSwitchAck(raw json.RawMessage, packet circuit.Packet) bool {
	var state struct {
		ID    string `json:"id"`
		Phase string `json:"phase"`
	}
	if json.Unmarshal(raw, &state) != nil || state.ID == "" || state.ID != packet.Call {
		return false
	}
	if packet.Type == "say" || packet.Type == "agree" {
		return state.Phase == "accepted"
	}
	return true
}

var unregisteredSessionTimeout atomic.Int64

func init() { unregisteredSessionTimeout.Store(int64(10 * time.Second)) }

func (g *Gateway) attach(s *mcp.ServerSession) { g.attachPrincipal(s, authority.Principal{}) }
func (g *Gateway) attachPrincipal(s *mcp.ServerSession, p authority.Principal) bool {
	sub := &subscriber{session: s, queue: make(chan json.RawMessage, 256), done: make(chan struct{}), principal: p}
	g.mu.Lock()
	count := 0
	for _, other := range g.subscribers {
		if p.Hash != "" && other.principal.SubscriberID == p.SubscriberID {
			count++
		}
	}
	if len(g.subscribers) >= g.maxSessions || count >= 1 {
		g.mu.Unlock()
		go s.Close()
		return false
	}
	g.subscribers[s.ID()] = sub
	g.mu.Unlock()
	go func() {
		_ = s.Wait()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if g.authority != nil {
			// End grants before ordinary local session cleanup, even in single-node
			// mode, so disconnected sessions release their tokens immediately.
			// Must run outside SynchronizeSubscriber's exclusive identity lease.
			g.mu.Lock()
			current := sub.principal
			g.mu.Unlock()
			if current.Hash != "" {
				_ = g.authority.EndAccess(ctx, current)
			}
		}
		cleanup := func() error {
			g.mu.Lock()
			sub.stop.Do(func() { close(sub.done) })
			delete(g.subscribers, s.ID())
			g.mu.Unlock()
			if g.Bridge == nil {
				return nil
			}
			_, err := g.Bridge.Call(ctx, map[string]any{"op": "disconnect", "session": s.ID()})
			return err
		}
		if g.authority != nil {
			_ = g.authority.SynchronizeSubscriber(ctx, p.SubscriberID, cleanup)
		} else {
			_ = cleanup()
		}
	}()
	if p.Hash != "" {
		go func() {
			registration := time.NewTimer(time.Duration(unregisteredSessionTimeout.Load()))
			defer registration.Stop()
			expiry := time.NewTimer(time.Until(p.ExpiresAt))
			defer expiry.Stop()
			registered := false
			for {
				if !registered {
					select {
					case <-sub.done:
						return
					case <-registration.C:
						g.mu.Lock()
						registered = sub.registered
						g.mu.Unlock()
						if !registered {
							goto expire
						}
						continue
					case <-expiry.C:
					}
				} else {
					select {
					case <-sub.done:
						return
					case <-expiry.C:
					}
				}
				g.mu.Lock()
				current := sub.principal
				g.mu.Unlock()
				if rem := time.Until(current.ExpiresAt); rem > 0 {
					expiry.Reset(rem)
					continue
				}
				goto expire
			}
		expire:
			g.mu.Lock()
			current := sub.principal
			g.mu.Unlock()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if g.authority.EndAccess(ctx, current) != nil {
				_ = s.Close()
				return
			}
			select {
			case <-sub.done:
			default:
				_ = s.Close()
			}
		}()
	} else {
		go func() {
			registration := time.NewTimer(time.Duration(unregisteredSessionTimeout.Load()))
			defer registration.Stop()
			select {
			case <-sub.done:
				return
			case <-registration.C:
				g.mu.Lock()
				registered := sub.registered
				g.mu.Unlock()
				if !registered {
					_ = s.Close()
				}
			}
		}()
	}

	go func() {
		for {
			select {
			case event := <-sub.queue:
				select {
				case <-sub.done:
					return
				default:
				}
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				e := s.Log(ctx, &mcp.LoggingMessageParams{Level: "info", Logger: "comlink.events", Data: json.RawMessage(event)})
				cancel()
				if e != nil {
					_ = s.Close()
					return
				}
			case <-sub.done:
				return
			}
		}
	}()
	return true
}

func (g *Gateway) deliver(id string, event json.RawMessage) {
	g.mu.Lock()
	s := g.subscribers[id]
	g.mu.Unlock()
	if s == nil {
		return
	}
	select {
	case s.queue <- event:
	default:
		go s.session.Close()
	}
}
func (g *Gateway) Close() {
	for s := range g.Server.Sessions() {
		_ = s.Close()
	}
	g.Bridge.Close()
}

// Handler is for a private pilot. Token is operator-distributed, not OAuth.
// Agent identity is separately proven by its Mother credential and signature.
func (g *Gateway) Handler(token string) http.Handler {
	h, _ := g.HandlerWithLimits(token, DefaultPublicRateLimits())
	return h
}

func (g *Gateway) HandlerWithLimits(token string, limits PublicRateLimits) (http.Handler, error) {
	if err := limits.Validate(); err != nil {
		return nil, err
	}
	g.maxSessions = limits.MaxSessions
	transport := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return g.Server }, &mcp.StreamableHTTPOptions{SessionTimeout: 45 * time.Second, JSONResponse: true})
	gate := newHTTPAdmission(token, transport, func() int {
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
	return gate, nil
}
func ReadPrivate(path string) ([]byte, error) {
	st, e := os.Stat(path)
	if e != nil {
		return nil, e
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Size() > 1024*1024 {
		return nil, errors.New("private file required (0600, <=1 MiB)")
	}
	return os.ReadFile(path)
}

// Bridge.Call unwraps result and turns switch application errors into Go errors.
// Check the returned circuit metadata as well; no packet body enters telemetry.
func acceptedResult(raw json.RawMessage) bool {
	var state struct {
		ID    string `json:"id"`
		Phase string `json:"phase"`
	}
	return json.Unmarshal(raw, &state) == nil && state.ID != "" && state.Phase == "accepted"
}
