package exchange

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/WillBeebe/comlink/internal/ownership"
	"github.com/WillBeebe/nexum/v3/circuit"
)

type RemoteEndpoint struct {
	Route                  ownership.Route
	Calls                  map[string]struct{} `json:"calls,omitempty"`
	MaxCalls               int                 `json:"max_calls,omitempty"`
	Owner, Number, Session string
	Generation             int64
	Credential             circuit.Credential
}
type remoteCall struct {
	route          ownership.Route
	caller, callee string
}

// RemoteSwitch binds paired authorization grants to real OTP circuit state.
// One instance serves an owner with multiple virtual partitions. Deliver must finish forwarding
// or discarding the event before returning, and honor its context. It must not
// call a home Authority under its identity lock or enqueue detached delivery.
type RemoteSwitch struct {
	Bridge            *Bridge
	mu                sync.Mutex
	registrations     map[string]RemoteEndpoint
	sessions          map[string]RemoteEndpoint
	deliveryFailures  map[string]bool
	calls             map[string]remoteCall
	byNumber          map[string]map[string]struct{}
	closing           map[string]map[string]ownership.Route
	registrationLocks [4096]sync.Mutex
	roots             map[string]string
	failed            atomic.Bool
}

func NewRemoteSwitch(ctx context.Context, path, codec string, roots map[string]string, deliver func(context.Context, RemoteEndpoint, json.RawMessage) error) (*RemoteSwitch, error) {
	if deliver == nil {
		return nil, errors.New("remote delivery callback required")
	}
	r := &RemoteSwitch{
		registrations:    map[string]RemoteEndpoint{},
		sessions:         map[string]RemoteEndpoint{},
		deliveryFailures: map[string]bool{},
		calls:            map[string]remoteCall{},
		byNumber:         map[string]map[string]struct{}{},
		closing:          map[string]map[string]ownership.Route{},
		roots:            map[string]string{},
	}
	for k, v := range roots {
		r.roots[k] = v
	}
	b, err := Start(ctx, path, codec, func(session string, event json.RawMessage) {
		var meta struct {
			Type   string `json:"type"`
			Call   string `json:"call"`
			Packet struct {
				Call string `json:"call"`
			} `json:"packet"`
		}
		_ = json.Unmarshal(event, &meta)
		callID := meta.Packet.Call
		if meta.Type == "closed" {
			callID = meta.Call
		}
		r.mu.Lock()
		ep, ok := r.sessions[session]
		if !ok {
			r.mu.Unlock()
			return
		}
		_, active := ep.Calls[callID]
		callRoute := ep.Route
		if c, exists := r.calls[callID]; exists {
			callRoute = c.route
		}
		wasClosing := false
		if meta.Type == "closed" {
			if active {
				r.markClosingLocked(callID)
				if m := r.closing[session]; m != nil {
					delete(m, callID)
					if len(m) == 0 {
						delete(r.closing, session)
					}
				}
				r.forgetCallLocked(callID)
			} else if closedRoute, okClosing := r.closing[session][callID]; okClosing {
				wasClosing = true
				callRoute = closedRoute
				delete(r.closing[session], callID)
				if len(r.closing[session]) == 0 {
					delete(r.closing, session)
				}
			}
		}
		var epOut RemoteEndpoint
		if meta.Type != "closed" || active || wasClosing {
			epOut = ep
			epOut.Route = callRoute
			epOut.Calls = map[string]struct{}{callID: {}}
		}
		r.mu.Unlock()
		if meta.Type == "closed" && !active && !wasClosing {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if deliver(ctx, epOut, event) != nil {
			r.mu.Lock()
			if _, exists := r.sessions[session]; exists {
				r.deliveryFailures[session] = true
			}
			r.mu.Unlock()
		}
	})
	if err != nil {
		return nil, err
	}
	r.Bridge = b
	return r, nil
}
func (r *RemoteSwitch) Close() { r.failed.Store(true); r.Bridge.Close(); <-r.Bridge.Done() }
func remoteIndex(number string) int {
	h := sha256.Sum256([]byte(number))
	return (int(h[0])<<8 | int(h[1])) % 4096
}
func (r *RemoteSwitch) forgetCall(id string) {
	r.forgetCallLocked(id)
}
func (r *RemoteSwitch) forgetCallLocked(id string) {
	if id == "" {
		return
	}
	call, ok := r.calls[id]
	if !ok {
		return
	}
	for _, number := range []string{call.caller, call.callee} {
		if set := r.byNumber[number]; set != nil {
			delete(set, id)
			if len(set) == 0 {
				delete(r.byNumber, number)
			}
		}
		if ep, exists := r.registrations[number]; exists {
			delete(ep.Calls, id)
			r.registrations[number] = ep
			if sep, sExists := r.sessions[ep.Session]; sExists {
				delete(sep.Calls, id)
				r.sessions[ep.Session] = sep
			}
		}
	}
	delete(r.calls, id)
}
func (r *RemoteSwitch) markClosingLocked(id string) {
	call, ok := r.calls[id]
	if !ok {
		return
	}
	for _, number := range []string{call.caller, call.callee} {
		if ep, exists := r.registrations[number]; exists {
			if _, sessionLive := r.sessions[ep.Session]; sessionLive {
				m := r.closing[ep.Session]
				if m == nil {
					m = map[string]ownership.Route{}
					r.closing[ep.Session] = m
				}
				m[id] = call.route
			}
		}
	}
}
func (r *RemoteSwitch) cleanupEndpointLocked(number, session string) {
	if set := r.byNumber[number]; set != nil {
		ids := make([]string, 0, len(set))
		for id := range set {
			ids = append(ids, id)
		}
		for _, id := range ids {
			r.forgetCallLocked(id)
		}
	}
	if ep, ok := r.registrations[number]; ok {
		ids := make([]string, 0, len(ep.Calls))
		for id := range ep.Calls {
			ids = append(ids, id)
		}
		for _, id := range ids {
			r.forgetCallLocked(id)
		}
	}
	delete(r.registrations, number)
	delete(r.sessions, session)
	delete(r.deliveryFailures, session)
	delete(r.closing, session)
}

// Consume must be wrapped by Receiver's owner-epoch and generation fences. It
// retains no speech and refuses attempts to change a live circuit's roles.
func (r *RemoteSwitch) Consume(ctx context.Context, source string, in ownership.Forward) error {
	_, err := r.Process(ctx, source, in)
	return err
}

func (r *RemoteSwitch) Process(ctx context.Context, _ string, in ownership.Forward) (json.RawMessage, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(in.Permits) != 2 || r.failed.Load() || in.Credential.Admitted(r.roots) != nil || in.Recipient.Admitted(r.roots) != nil || in.Packet.From != in.Credential.Number || in.Packet.To != in.Recipient.Number {
		return nil, ownership.ErrFenced
	}
	a, b := remoteIndex(in.Packet.From), remoteIndex(in.Packet.To)
	if a > b {
		a, b = b, a
	}
	r.registrationLocks[a].Lock()
	defer r.registrationLocks[a].Unlock()
	if a != b {
		r.registrationLocks[b].Lock()
		defer r.registrationLocks[b].Unlock()
	}
	for _, credential := range []circuit.Credential{in.Credential, in.Recipient} {
		var grant ownership.Permit
		for _, p := range in.Permits {
			if p.Number == credential.Number {
				grant = p
			}
		}
		if grant.Number == "" || grant.MaxCalls < 0 || grant.MaxCalls > 128 {
			return nil, ownership.ErrFenced
		}
		r.mu.Lock()
		ep, exists := r.registrations[credential.Number]
		r.mu.Unlock()
		if exists && (ep.Owner != grant.Owner || ep.Generation != grant.Generation) {
			return nil, ownership.ErrFenced
		} // generation change must have discarded the old endpoint first
		if exists {
			if ep.Credential.Owner.ID() != credential.Owner.ID() {
				return nil, ownership.ErrFenced
			}
			continue
		}
		maxCalls := grant.MaxCalls
		if maxCalls == 0 {
			maxCalls = 1
		}
		h := sha256.Sum256([]byte(fmt.Sprintf("%s/%s/%d", grant.Owner, grant.Number, grant.Generation)))
		session := "owner-" + hex.EncodeToString(h[:])
		ep = RemoteEndpoint{
			Owner:      grant.Owner,
			Number:     grant.Number,
			Session:    session,
			Generation: grant.Generation,
			MaxCalls:   maxCalls,
			Calls:      map[string]struct{}{},
			Credential: credential,
		}
		if _, err := r.Bridge.Call(ctx, map[string]any{"op": "register", "session": session, "credential": credential, "max_calls": maxCalls}); err != nil {
			if ctx.Err() != nil {
				cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				_, cleanupErr := r.Bridge.Call(cleanup, map[string]any{"op": "disconnect", "session": session})
				cancel()
				if cleanupErr != nil {
					r.Close()
				}
			}
			return nil, err
		}
		r.mu.Lock()
		r.registrations[ep.Number] = ep
		r.sessions[session] = ep
		r.mu.Unlock()
	}
	if r.deliveryFailed(in.Credential.Number, in.Recipient.Number) {
		r.discardEndpoints(in.Credential.Number, in.Recipient.Number)
		return nil, ownership.ErrFenced
	}
	r.mu.Lock()
	binding, exists := r.calls[in.Packet.Call]
	claimed := remoteCall{in.Route, in.Permits[0].Caller, in.Permits[0].Callee}
	if in.Packet.Type == "dial" {
		callerEP := r.registrations[claimed.caller]
		calleeEP := r.registrations[claimed.callee]
		callerLimit := callerEP.MaxCalls
		if callerLimit <= 0 {
			callerLimit = 1
		}
		calleeLimit := calleeEP.MaxCalls
		if calleeLimit <= 0 {
			calleeLimit = 1
		}
		if exists || len(r.calls) >= 65536 || len(r.byNumber[claimed.caller]) >= callerLimit || len(r.byNumber[claimed.callee]) >= calleeLimit {
			r.mu.Unlock()
			return nil, ownership.ErrFenced
		}
		r.calls[in.Packet.Call] = claimed
		for _, number := range []string{claimed.caller, claimed.callee} {
			set := r.byNumber[number]
			if set == nil {
				set = map[string]struct{}{}
				r.byNumber[number] = set
			}
			set[in.Packet.Call] = struct{}{}
			ep := r.registrations[number]
			ep.Route = in.Route
			if ep.Calls == nil {
				ep.Calls = map[string]struct{}{}
			}
			ep.Calls[in.Packet.Call] = struct{}{}
			r.registrations[number] = ep
			r.sessions[ep.Session] = ep
		}
	} else if !exists || binding != claimed {
		r.mu.Unlock()
		return nil, ownership.ErrFenced
	}
	session := r.registrations[in.Packet.From].Session
	r.mu.Unlock()
	if err := ctx.Err(); err != nil {
		if in.Packet.Type == "dial" {
			r.mu.Lock()
			r.forgetCallLocked(in.Packet.Call)
			r.mu.Unlock()
		}
		return nil, err
	}
	out, err := r.Bridge.Call(ctx, map[string]any{"op": "packet", "session": session, "epoch": in.Packet.Epoch, "packet": in.Packet})
	if ctx.Err() != nil || r.deliveryFailed(in.Credential.Number, in.Recipient.Number) {
		// OTP disconnect fences this session's pending codec completions before
		// acknowledgement. Its ordered response also waits for preceding event
		// callbacks. An ordinary token deadline must not kill unrelated partitions.
		r.discardEndpoints(in.Credential.Number, in.Recipient.Number)
		return nil, ownership.ErrFenced
	}
	if err != nil && in.Packet.Type == "dial" {
		r.mu.Lock()
		r.forgetCallLocked(in.Packet.Call)
		r.mu.Unlock()
	} else if err == nil && (in.Packet.Type == "hangup" || in.Packet.Type == "reject") {
		r.mu.Lock()
		r.markClosingLocked(in.Packet.Call)
		r.forgetCallLocked(in.Packet.Call)
		r.mu.Unlock()
	}
	return out, err
}

// Invalidate is the generation-fence cleanup callback. Only affected old
// registrations/calls are removed; no authority RPC is made under this fence.
func (r *RemoteSwitch) Invalidate(ctx context.Context, in ownership.Invalidation) error {
	guard := &r.registrationLocks[remoteIndex(in.Number)]
	guard.Lock()
	defer guard.Unlock()
	r.mu.Lock()
	ep, ok := r.registrations[in.Number]
	if !ok || ep.Owner != in.Owner || ep.Generation >= in.Minimum {
		r.mu.Unlock()
		return nil
	}
	r.mu.Unlock()
	// Keep r.sessions mapped through disconnect so OTP closed events reach both
	// homes and emit closure before deleting session/call metadata.
	_, err := r.Bridge.Call(ctx, map[string]any{"op": "disconnect", "session": ep.Session})
	r.mu.Lock()
	if cur, exists := r.registrations[in.Number]; exists && cur.Session == ep.Session {
		r.cleanupEndpointLocked(in.Number, ep.Session)
	}
	r.mu.Unlock()
	if err != nil {
		r.Close()
	}
	return err
}

func (r *RemoteSwitch) endpointInPartitionLocked(number string, ep RemoteEndpoint, partition string) bool {
	if ep.Route.Partition == partition {
		return true
	}
	for id := range r.byNumber[number] {
		if r.calls[id].route.Partition == partition {
			return true
		}
	}
	return false
}

// DiscardPartition is called under the partition's exclusive ownership fence.
// Registration locks also protect endpoints reused by another partition.
func (r *RemoteSwitch) DiscardPartition(ctx context.Context, partition string) error {
	r.mu.Lock()
	var numbers []string
	for n, ep := range r.registrations {
		if r.endpointInPartitionLocked(n, ep, partition) {
			numbers = append(numbers, n)
		}
	}
	r.mu.Unlock()
	for _, n := range numbers {
		guard := &r.registrationLocks[remoteIndex(n)]
		guard.Lock()
		r.mu.Lock()
		ep, ok := r.registrations[n]
		match := ok && r.endpointInPartitionLocked(n, ep, partition)
		r.mu.Unlock()
		if !match {
			guard.Unlock()
			continue
		}
		// Keep the session mapped through disconnect so OTP closed events reach both
		// homes and release their matching reservations before the handoff completes.
		_, err := r.Bridge.Call(ctx, map[string]any{"op": "disconnect", "session": ep.Session})
		r.mu.Lock()
		if cur, exists := r.registrations[n]; exists && cur.Session == ep.Session {
			r.cleanupEndpointLocked(n, ep.Session)
		}
		r.mu.Unlock()
		guard.Unlock()
		if err != nil {
			r.Close()
			return err
		}
	}
	return nil
}

func (r *RemoteSwitch) Ready(context.Context) error {
	if r.failed.Load() {
		return ownership.ErrFenced
	}
	select {
	case <-r.Bridge.Done():
		return ownership.ErrFenced
	default:
		return nil
	}
}

// Both endpoint registration locks are held by Process. Keep mappings through
// disconnect so the surviving peer receives closure, then discard the metadata.
// Only an unacknowledged cleanup requires the conservative whole-owner fence.
func (r *RemoteSwitch) discardEndpoints(numbers ...string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	seen := make(map[string]bool, len(numbers))
	for _, number := range numbers {
		if seen[number] {
			continue
		}
		seen[number] = true
		r.mu.Lock()
		ep, ok := r.registrations[number]
		r.mu.Unlock()
		if !ok {
			continue
		}
		_, err := r.Bridge.Call(ctx, map[string]any{"op": "disconnect", "session": ep.Session})
		r.mu.Lock()
		if cur, exists := r.registrations[number]; exists && cur.Session == ep.Session {
			r.cleanupEndpointLocked(number, ep.Session)
		}
		r.mu.Unlock()
		if err != nil {
			r.Close()
			return
		}
	}
}
func (r *RemoteSwitch) deliveryFailed(numbers ...string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, number := range numbers {
		if r.deliveryFailures[r.registrations[number].Session] {
			return true
		}
	}
	return false
}
