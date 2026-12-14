package ownership

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strings"
	"sync"
	"time"
)

const PermitTTL = 5 * time.Second

// Allow a bounded issuing-clock lead without extending the consumer deadline.
const PermitClockSkew = time.Second

// Permit authorizes exactly one original signed packet on one owner epoch.
// Caller/Callee retain the initial dial direction even when replies reverse it.
type Permit struct {
	Owner      string    `json:"owner"`
	Number     string    `json:"number"`
	Generation int64     `json:"generation"`
	Route      Route     `json:"route"`
	PacketHash string    `json:"packet_hash"`
	Caller     string    `json:"caller"`
	Callee     string    `json:"callee"`
	MaxCalls   int       `json:"max_calls,omitempty"`
	ExpiresAt  time.Time `json:"expires_at"`
	Signature  []byte    `json:"signature"`
}

func (p Permit) wire() []byte {
	p.Signature = nil
	b, _ := json.Marshal(p)
	return append([]byte("github.com/WillBeebe/comlink/owner-permit/v1\x00"), b...)
}
func (p *Permit) Sign(key ed25519.PrivateKey) { p.Signature = ed25519.Sign(key, p.wire()) }

type Issuer struct {
	Key      ed25519.PublicKey
	Prefixes []string
}
type Invalidation struct {
	Owner   string `json:"owner"`
	Number  string `json:"number"`
	Minimum int64  `json:"minimum"`
}
type Revoker interface {
	Invalidate(context.Context, Invalidation) error
}

// Authorizations fences identity generations at the actual delivery owner.
// Floors survive restart; no grants, packets or pending speech are persisted.
type Authorizations struct {
	store       *Fences
	issuers     map[string]Issuer
	stripes     [4096]sync.RWMutex
	mu          sync.RWMutex
	floors      map[[32]byte]int64
	maxSubjects int
	discard     func(context.Context, Invalidation) error
}

func subject(owner, number string) [32]byte { return sha256.Sum256([]byte(owner + "\x00" + number)) }
func stripe(key [32]byte) int               { return (int(key[0])<<8 | int(key[1])) % 4096 }
func OpenAuthorizations(dir string, maxSubjects int, issuers map[string]Issuer, discard func(context.Context, Invalidation) error) (*Authorizations, error) {
	if maxSubjects < 1 || maxSubjects > 10000000 || len(issuers) == 0 || discard == nil {
		return nil, ErrFenced
	}
	copied := map[string]Issuer{}
	prefixOwners := map[string]bool{}
	for owner, v := range issuers {
		if !validID.MatchString(owner) || len(v.Key) != ed25519.PublicKeySize || len(v.Prefixes) == 0 {
			return nil, ErrFenced
		}
		for _, p := range v.Prefixes {
			if len(p) != 8 || strings.Trim(p, "0123456789abcdefghijklmnopqrstuvwxyz") != "" || prefixOwners[p] {
				return nil, ErrFenced
			}
		}
		for _, prefix := range v.Prefixes {
			prefixOwners[prefix] = true
		}
		copied[owner] = Issuer{append(ed25519.PublicKey(nil), v.Key...), append([]string(nil), v.Prefixes...)}
	}
	f, err := Open(dir, 1, 1)
	if err != nil {
		return nil, err
	}
	a := &Authorizations{store: f, issuers: copied, floors: map[[32]byte]int64{}, maxSubjects: maxSubjects, discard: discard}
	if _, err = f.db.Exec(`CREATE TABLE IF NOT EXISTS remote_generations(subject BLOB PRIMARY KEY CHECK(length(subject)=32),minimum INTEGER NOT NULL CHECK(minimum>0))`); err != nil {
		f.Close()
		return nil, err
	}
	rows, err := f.db.Query(`SELECT subject,minimum FROM remote_generations`)
	if err != nil {
		f.Close()
		return nil, err
	}
	var loadErr error
	for rows.Next() {
		var key []byte
		var minimum int64
		if err = rows.Scan(&key, &minimum); err != nil || len(key) != 32 || minimum < 1 || len(a.floors) >= maxSubjects {
			loadErr = ErrFenced
			break
		}
		a.floors[[32]byte(key)] = minimum
	}
	if loadErr == nil {
		loadErr = rows.Err()
	}
	rows.Close()
	if loadErr != nil {
		f.Close()
		return nil, loadErr
	}
	return a, nil
}
func (a *Authorizations) Close() error { return a.store.Close() }
func (a *Authorizations) owned(owner, number string) bool {
	v, ok := a.issuers[owner]
	if !ok || len(number) != 128 || strings.Trim(number, "0123456789abcdefghijklmnopqrstuvwxyz") != "" {
		return false
	}
	for _, prefix := range v.Prefixes {
		if strings.HasPrefix(number, prefix) {
			return true
		}
	}
	return false
}

// Invalidate runs under an identity write fence through durable floor commit
// and synchronous removal of affected live circuit state. Retry is idempotent.
func (a *Authorizations) Invalidate(ctx context.Context, in Invalidation) error {
	if !a.owned(in.Owner, in.Number) || in.Minimum < 1 {
		return ErrFenced
	}
	f := a.store
	f.lifecycle.RLock()
	defer f.lifecycle.RUnlock()
	if f.closed {
		return ErrFenced
	}
	key := subject(in.Owner, in.Number)
	lease := &a.stripes[stripe(key)]
	lease.Lock()
	defer lease.Unlock()
	a.mu.Lock()
	old, exists := a.floors[key]
	if !exists && len(a.floors) >= a.maxSubjects {
		a.mu.Unlock()
		return ErrCapacity
	}
	// Publish the stronger RAM fence before the disk operation. Failed or
	// ambiguous writes never reopen this process to old grants.
	if in.Minimum > old {
		a.floors[key] = in.Minimum
	}
	a.mu.Unlock()
	if _, err := f.db.ExecContext(ctx, `INSERT INTO remote_generations(subject,minimum) VALUES(?,?) ON CONFLICT(subject) DO UPDATE SET minimum=max(minimum,excluded.minimum)`, key[:], in.Minimum); err != nil {
		return err
	}
	// Cleanup must remove generations BELOW Minimum, never newer calls.
	return a.discard(ctx, in)
}

// Use validates both home authorities' packet-specific grants before entering
// the irreversible consumer. It never calls back to a home authority while
// holding delivery fences, avoiding distributed reader/writer lock cycles.
func (a *Authorizations) Use(ctx context.Context, source string, in Forward, consume func(context.Context) error) error {
	if consume == nil || !in.Route.valid() || len(in.Permits) != 2 || in.Route.Partition != CircuitPartition(in.Permits[0].Caller) {
		return ErrFenced
	}
	f := a.store
	f.lifecycle.RLock()
	defer f.lifecycle.RUnlock()
	if f.closed {
		return ErrFenced
	}
	now := time.Now()
	hash := in.Packet.Hash()
	keys := make([][32]byte, 2)
	indices := []int{}
	seen := map[string]bool{}
	for i, p := range in.Permits {
		if !a.owned(p.Owner, p.Number) || p.Generation < 1 || p.MaxCalls < 0 || p.MaxCalls > 128 || p.Route != in.Route || p.PacketHash != hash || !now.Before(p.ExpiresAt) || p.ExpiresAt.After(now.Add(PermitTTL+PermitClockSkew)) || p.Caller == p.Callee || (p.Number != p.Caller && p.Number != p.Callee) || (in.Packet.From != p.Caller && in.Packet.From != p.Callee) || (in.Packet.To != p.Caller && in.Packet.To != p.Callee) || seen[p.Number] || !ed25519.Verify(a.issuers[p.Owner].Key, p.wire(), p.Signature) {
			return ErrFenced
		}
		if p.Number == in.Packet.From && p.Owner != source {
			return ErrFenced
		}
		if i > 0 && (p.Caller != in.Permits[0].Caller || p.Callee != in.Permits[0].Callee) {
			return ErrFenced
		}
		if in.Packet.Type == "dial" && (in.Packet.From != p.Caller || in.Packet.To != p.Callee) {
			return ErrFenced
		}
		seen[p.Number] = true
		keys[i] = subject(p.Owner, p.Number)
		indices = append(indices, stripe(keys[i]))
	}
	deadline := in.Permits[0].ExpiresAt
	if in.Permits[1].ExpiresAt.Before(deadline) {
		deadline = in.Permits[1].ExpiresAt
	}
	if limit := now.Add(PermitTTL); limit.Before(deadline) {
		deadline = limit
	}
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	sort.Ints(indices)
	if indices[0] == indices[1] {
		indices = indices[:1]
	}
	for _, i := range indices {
		a.stripes[i].RLock()
	}
	defer func() {
		for j := len(indices) - 1; j >= 0; j-- {
			a.stripes[indices[j]].RUnlock()
		}
	}()
	now = time.Now()
	a.mu.RLock()
	valid := true
	for i, p := range in.Permits {
		if p.Generation < a.floors[keys[i]] || !now.Before(p.ExpiresAt) {
			valid = false
		}
	}
	a.mu.RUnlock()
	if !valid {
		return ErrFenced
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return consume(ctx)
}

// VerifyPermit verifies a single packet-bound home-authority grant. Generation
// floors and paired consent are checked by Authorizations.Use at delivery.
func VerifyPermit(issuers map[string]Issuer, p Permit, route Route, packetHash, caller, callee string) error {
	v, ok := issuers[p.Owner]
	if !ok || len(v.Key) != ed25519.PublicKeySize || route.Partition != CircuitPartition(caller) || !route.valid() || p.Route != route || p.PacketHash != packetHash || p.Caller != caller || p.Callee != callee || caller == callee || len(p.Number) != 128 || p.Generation < 1 || p.MaxCalls < 0 || p.MaxCalls > 128 || (p.Number != caller && p.Number != callee) || !time.Now().Before(p.ExpiresAt) || p.ExpiresAt.After(time.Now().Add(PermitTTL+PermitClockSkew)) {
		return ErrFenced
	}
	owned := false
	for _, prefix := range v.Prefixes {
		if len(prefix) == 8 && strings.HasPrefix(p.Number, prefix) {
			owned = true
		}
	}
	if !owned || !ed25519.Verify(v.Key, p.wire(), p.Signature) {
		return ErrFenced
	}
	return nil
}

// CircuitPartition is stable across route caches and machines. The first
// version uses 256 stable virtual partitions per issuer. Membership changes
// never change this mapping; only the directory owner and epoch change.
func CircuitPartition(caller string) string {
	if len(caller) != 128 || strings.Trim(caller, "0123456789abcdefghijklmnopqrstuvwxyz") != "" {
		return ""
	}
	h := sha256.Sum256([]byte(caller))
	return "calls-v2-" + caller[:8] + "-" + hex.EncodeToString(h[:1])
}

type Closure struct {
	Route      Route  `json:"route"`
	Number     string `json:"number"`
	Call       string `json:"call"`
	Generation int64  `json:"generation"`
}
