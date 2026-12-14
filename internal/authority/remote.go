package authority

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"github.com/WillBeebe/comlink/internal/admission"
	"math"
	"sync"
	"sync/atomic"
	"time"

	"github.com/WillBeebe/comlink/internal/ownership"
	"github.com/WillBeebe/nexum/v3/circuit"
)

type RemoteConfig struct {
	Owner        string
	Issuers      map[string]ownership.Issuer
	Destinations []ownership.Revoker
}
type remoteAuthorization struct {
	config   RemoteConfig
	mu       sync.Mutex
	pending  map[string]int64
	rpcSlots chan struct{}
	calls    map[string]map[string]remoteReservation
	seen     map[string]map[string]bool
}

// ConfigureRemote is a startup barrier. Every configured delivery owner must
// fence pre-restart grants before new grants can be minted. Do not modify the
// membership while serving: adding an owner requires this barrier again.
func (a *Authority) ConfigureRemote(ctx context.Context, cfg RemoteConfig) error {
	a.lifecycle.Lock()
	defer a.lifecycle.Unlock()
	if a.closed || a.remote != nil || len(cfg.Destinations) == 0 {
		return admission.ErrDenied
	}
	own, ok := cfg.Issuers[cfg.Owner]
	if !ok || !ed25519.PublicKey(own.Key).Equal(ed25519.PublicKey(a.issuer.Signing)) {
		return admission.ErrDenied
	}
	// Every locally issued prefix must route back to this same home. In
	// particular, activating mother numbers without updating the shared fleet
	// issuer map must fail at startup, before any endpoint can enroll.
	for prefix := range a.roots {
		found := false
		for _, p := range own.Prefixes {
			if p == prefix {
				found = true
				break
			}
		}
		if !found {
			return admission.ErrDenied
		}
	}
	cfg.Destinations = append([]ownership.Revoker(nil), cfg.Destinations...)
	for _, d := range cfg.Destinations {
		if d == nil {
			return admission.ErrDenied
		}
	}
	copied := map[string]ownership.Issuer{}
	prefixes := map[string]bool{}
	for owner, v := range cfg.Issuers {
		if len(v.Key) != ed25519.PublicKeySize || len(v.Prefixes) == 0 {
			return admission.ErrDenied
		}
		for _, p := range v.Prefixes {
			if len(p) != 8 || prefixes[p] {
				return admission.ErrDenied
			}
			prefixes[p] = true
		}
		copied[owner] = ownership.Issuer{Key: append(ed25519.PublicKey(nil), v.Key...), Prefixes: append([]string(nil), v.Prefixes...)}
	}
	cfg.Issuers = copied
	remote := &remoteAuthorization{config: cfg, pending: map[string]int64{}, rpcSlots: make(chan struct{}, 64), calls: map[string]map[string]remoteReservation{}, seen: map[string]map[string]bool{}}
	rows, err := a.db.QueryContext(ctx, `SELECT number,generation FROM comlink_subscribers`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var number string
		var generation int64
		if err = rows.Scan(&number, &generation); err != nil || generation == math.MaxInt64 {
			rows.Close()
			return admission.ErrDenied
		}
		remote.pending[number] = generation + 1
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	if err = remote.flush(ctx); err != nil {
		return err
	}
	a.mu.Lock()
	a.remote = remote
	a.mu.Unlock()
	return nil
}
func (r *remoteAuthorization) flush(ctx context.Context) error {
	r.mu.Lock()
	pending := make(map[string]int64, len(r.pending))
	for n, g := range r.pending {
		pending[n] = g
	}
	r.mu.Unlock()
	var first error
	for number, generation := range pending {
		err := r.broadcast(ctx, ownership.Invalidation{Owner: r.config.Owner, Number: number, Minimum: generation})
		if first == nil {
			first = err
		}
		if err == nil {
			r.mu.Lock()
			if r.pending[number] == generation {
				delete(r.pending, number)
			}
			r.mu.Unlock()
		}
	}
	return first
}
func (a *Authority) invalidateRemote(ctx context.Context, id string, minimum int64) error {
	if a.remote == nil {
		return nil
	}
	a.mu.RLock()
	var sub Subscriber
	err := json.Unmarshal(a.verified[id], &sub)
	a.mu.RUnlock()
	if err != nil {
		return admission.ErrDenied
	}
	r := a.remote
	r.mu.Lock()
	delete(r.calls, sub.Credential.Number)
	delete(r.seen, sub.Credential.Number)
	if minimum > r.pending[sub.Credential.Number] {
		r.pending[sub.Credential.Number] = minimum
	}
	r.mu.Unlock()
	// Flush only this subject: unrelated stalled invalidations must not serialize
	// a healthy identity's policy change.
	first := r.broadcast(ctx, ownership.Invalidation{Owner: r.config.Owner, Number: sub.Credential.Number, Minimum: minimum})
	if first == nil {
		r.mu.Lock()
		if r.pending[sub.Credential.Number] == minimum {
			delete(r.pending, sub.Credential.Number)
		}
		r.mu.Unlock()
	}
	return first
}

// FlushRemoteInvalidations retries ambiguous cleanup without resurrecting an
// access token. Restart uses ConfigureRemote to reconstruct conservative floors
// from durable generations even if the RAM retry queue was lost.
func (a *Authority) FlushRemoteInvalidations(ctx context.Context) error {
	a.lifecycle.RLock()
	defer a.lifecycle.RUnlock()
	if a.closed || a.remote == nil {
		return admission.ErrDenied
	}
	return a.remote.flush(ctx)
}

type PermitRequest struct {
	Route      ownership.Route    `json:"route"`
	Caller     string             `json:"caller"`
	Callee     string             `json:"callee"`
	MaxCalls   int                `json:"max_calls,omitempty"`
	Credential circuit.Credential `json:"credential"`
	Packet     circuit.Packet     `json:"packet"`
}

// RemotePermit must be invoked with the currently authenticated local MCP
// principal. For a remote recipient the private gateway resolves its connected
// principal and separately verifies the requesting sender's signed permit.
func (a *Authority) RemotePermit(ctx context.Context, p Principal, session string, in PermitRequest) (out ownership.Permit, err error) {
	err = a.Use(ctx, p, func(sub Subscriber) error {
		if a.remote == nil || len(session) < 16 || in.Route.Partition != ownership.CircuitPartition(in.Caller) {
			return admission.ErrDenied
		}
		r := a.remote
		r.mu.Lock()
		blocked := r.pending[sub.Credential.Number] != 0
		r.mu.Unlock()
		if blocked {
			return errors.New("remote invalidation incomplete")
		}
		roots := map[string]string{}
		for _, v := range r.config.Issuers {
			for _, prefix := range v.Prefixes {
				roots[prefix] = base64.StdEncoding.EncodeToString(v.Key)
			}
		}
		if in.Credential.Admitted(roots) != nil || in.Packet.Verify(in.Credential.Owner) != nil || in.Credential.Number != in.Packet.From || in.Caller == in.Callee || (sub.Credential.Number != in.Caller && sub.Credential.Number != in.Callee) || (in.Packet.From != in.Caller && in.Packet.From != in.Callee) || (in.Packet.To != in.Caller && in.Packet.To != in.Callee) {
			return admission.ErrDenied
		}
		if in.Packet.Type == "dial" && (in.Packet.From != in.Caller || in.Packet.To != in.Callee || (sub.Credential.Number == in.Packet.From && in.Packet.Epoch != circuit.SessionEpoch(session))) {
			return admission.ErrDenied
		}
		if sub.Credential.Number == in.Packet.From && !same(sub.Credential, in.Credential) {
			return admission.ErrDenied
		}
		if sub.Credential.Number == in.Callee && !sub.Policy.Accepts(in.Caller) {
			return admission.ErrDenied
		}
		if in.MaxCalls < 0 || in.MaxCalls > 128 {
			return admission.ErrDenied
		}
		limit := in.MaxCalls
		if limit == 0 {
			limit = 1
		}
		reservation := remoteReservation{Route: in.Route, Call: in.Packet.Call, Caller: in.Caller, Callee: in.Callee, Generation: sub.Generation}
		r.mu.Lock()
		byCall := r.calls[sub.Credential.Number]
		existing, reserved := byCall[in.Packet.Call]
		if reserved {
			if existing.Route != reservation.Route || existing.Call != reservation.Call || existing.Caller != reservation.Caller || existing.Callee != reservation.Callee || existing.Generation != reservation.Generation || (in.Packet.Type == "dial" && existing.DialHash != in.Packet.Hash()) {
				r.mu.Unlock()
				return admission.ErrDenied
			}
		} else {
			seen := r.seen[sub.Credential.Number]
			if in.Packet.Type != "dial" || len(byCall) >= limit || len(seen) >= 4096 || seen[in.Packet.Call] {
				r.mu.Unlock()
				return admission.ErrDenied
			}
			if seen == nil {
				seen = map[string]bool{}
				r.seen[sub.Credential.Number] = seen
			}
			if byCall == nil {
				byCall = map[string]remoteReservation{}
				r.calls[sub.Credential.Number] = byCall
			}
			seen[in.Packet.Call] = true
			reservation.DialHash = in.Packet.Hash()
			byCall[in.Packet.Call] = reservation
		}
		r.mu.Unlock()
		expires := time.Now().Add(ownership.PermitTTL)
		if p.ExpiresAt.Before(expires) {
			expires = p.ExpiresAt
		}
		if sub.Binding.ExpiresAt.Before(expires) {
			expires = sub.Binding.ExpiresAt
		}
		out = ownership.Permit{Owner: r.config.Owner, Number: sub.Credential.Number, Generation: sub.Generation, Route: in.Route, PacketHash: in.Packet.Hash(), Caller: in.Caller, Callee: in.Callee, MaxCalls: in.MaxCalls, ExpiresAt: expires}
		out.Sign(a.cfg.Issuer.Signing)
		return nil
	})
	return
}

func (a *Authority) VerifyRemoteSender(ctx context.Context, source string, in PermitRequest, grant ownership.Permit) error {
	a.lifecycle.RLock()
	defer a.lifecycle.RUnlock()
	if a.closed || a.remote == nil || ctx.Err() != nil || source != grant.Owner || grant.Number != in.Packet.From {
		return admission.ErrDenied
	}
	return ownership.VerifyPermit(a.remote.config.Issuers, grant, in.Route, in.Packet.Hash(), in.Caller, in.Callee)
}

func (a *Authority) RemoteEnabled() bool {
	a.lifecycle.RLock()
	defer a.lifecycle.RUnlock()
	return !a.closed && a.remote != nil
}

// Bound fanout concurrency without serializing unrelated identity mutations.
func (r *remoteAuthorization) broadcast(ctx context.Context, in ownership.Invalidation) error {
	var next atomic.Uint64
	var wg sync.WaitGroup
	var mu sync.Mutex
	var first error
	for range min(16, len(r.config.Destinations)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i := int(next.Add(1)) - 1
				if i >= len(r.config.Destinations) {
					return
				}
				var err error
				select {
				case r.rpcSlots <- struct{}{}:
					err = r.config.Destinations[i].Invalidate(ctx, in)
					<-r.rpcSlots
				case <-ctx.Done():
					err = ctx.Err()
				}
				if err != nil {
					mu.Lock()
					if first == nil {
						first = err
					}
					mu.Unlock()
				}
			}
		}()
	}
	wg.Wait()
	return first
}

// Multi-call RAM reservations per connected identity, bounded by registered MaxCalls (1..128).
// A failed/uncertain dial is released by EndAccess/renewal, never a TTL alone.
type remoteReservation struct {
	Route                          ownership.Route
	Call, Caller, Callee, DialHash string
	Generation                     int64
}

// CloseRemoteReservation accepts only the actual fenced circuit owner's
// authenticated closure. Stale close notifications cannot release a newer call.
// No identity lease is taken here: a revocation may be waiting for this owner.
func (a *Authority) CloseRemoteReservation(ctx context.Context, source string, in ownership.Closure) error {
	// A revocation can be waiting for the remote owner that is sending this
	// closure. Do not wait behind a lifecycle writer on that callback path.
	a.mu.RLock()
	r, closed := a.remote, a.closed
	a.mu.RUnlock()
	if closed || r == nil || source != in.Route.Owner || ctx.Err() != nil {
		return admission.ErrDenied
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	byCall := r.calls[in.Number]
	current, ok := byCall[in.Call]
	if ok && current.Route == in.Route && current.Call == in.Call && current.Generation == in.Generation {
		delete(byCall, in.Call)
		if len(byCall) == 0 {
			delete(r.calls, in.Number)
		}
	}
	return nil
}

// RemoteCall reads the caller/callee binding established by the original dial.
// The identity lease ends before any network operation.
func (a *Authority) RemoteCall(ctx context.Context, p Principal, call string) (out PermitRequest, err error) {
	err = a.Use(ctx, p, func(sub Subscriber) error {
		if a.remote == nil {
			return admission.ErrDenied
		}
		a.remote.mu.Lock()
		defer a.remote.mu.Unlock()
		v, ok := a.remote.calls[sub.Credential.Number][call]
		if !ok || v.Generation != p.Generation {
			return admission.ErrDenied
		}
		out.Route, out.Caller, out.Callee = v.Route, v.Caller, v.Callee
		return nil
	})
	return
}

// AcceptRemoteEvent checks only immutable reservation metadata. Never acquire
// an identity lease here: revocation can be awaiting this delivery callback.
func (a *Authority) AcceptRemoteEvent(source string, in ownership.Closure) bool {
	a.mu.RLock()
	r, closed := a.remote, a.closed
	a.mu.RUnlock()
	if closed || r == nil || source != in.Route.Owner {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	v, ok := r.calls[in.Number][in.Call]
	return ok && v.Route == in.Route && v.Call == in.Call && v.Generation == in.Generation
}
