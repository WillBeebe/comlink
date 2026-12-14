package authority

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"github.com/WillBeebe/comlink/internal/admission"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/WillBeebe/nexum/v3/circuit"
	"github.com/WillBeebe/nexum/v3/identity"
	"github.com/modelcontextprotocol/go-sdk/auth"
	"golang.org/x/sys/unix"
	_ "modernc.org/sqlite"
)

type Config struct {
	Issuer           circuit.Identity
	Prefix           string
	Audience         string
	MaxSubscribers   int
	EnrollmentPaused bool
	ReservedNumbers  bool
}
type Subscriber struct {
	ID         string
	Credential circuit.Credential
	Binding    identity.Binding
	Generation int64
	Policy     admission.CallPolicy
	Revoked    bool
}
type Principal struct {
	Hash         string
	SubscriberID string
	Generation   int64
	ExpiresAt    time.Time
}
type pending struct {
	challenge admission.Challenge
	key       string
}
type ownerRate struct {
	at    time.Time
	count int
}
type Authority struct {
	remote            *remoteAuthorization
	statsFailed       atomic.Bool
	statsMu           sync.Mutex
	statsBatch        *acceptedBatch
	closed            bool
	lockFile          *os.File
	closeOnce         sync.Once
	closeErr          error
	mu                sync.RWMutex
	lifecycle         sync.RWMutex
	leases            [4096]sync.RWMutex
	challengeLeases   [4096]sync.Mutex
	challengeBuilding int
	verified          map[string][]byte
	numbers           map[string]string
	db                *sql.DB
	cfg               Config
	issuer            circuit.Public
	roots             map[string]string
	challenges        map[string]pending
	pending           map[string]string
	tokens            map[string]Principal
	rates             map[string]ownerRate
	// OnInvalidate must disconnect the principal's switch and MCP sessions before
	// returning its wait function. It runs under the identity lease, without the metadata lock, and must not
	// call Authority. The returned wait runs after unlocking, so SDK graceful
	// session closure cannot deadlock against queued admission checks.
	OnInvalidate func(context.Context, string) (func(context.Context) error, error)
}

func Open(dir string, cfg Config, initialize bool) (*Authority, error) {
	issuer, err := cfg.Issuer.Public()
	u, e := url.Parse(cfg.Audience)
	if err != nil || e != nil || u.Host == "" || u.Path != "/mcp" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Scheme != "https" && !(u.Scheme == "http" && (u.Hostname() == "127.0.0.1" || u.Hostname() == "::1"))) || len(cfg.Prefix) != 8 || !admission.ValidNumber(cfg.Prefix+strings.Repeat("0", 120)) || cfg.MaxSubscribers < 1 || cfg.MaxSubscribers > 1000000 {
		return nil, admission.ErrDenied
	}
	if initialize {
		if err = os.MkdirAll(dir, 0700); err != nil {
			return nil, err
		}
	}
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return nil, errors.New("private admission directory required")
	}
	// The live operation lock is process-local. Refuse a second authority
	// process on this state directory so revocation remains linear with calls.
	lockPath := filepath.Join(dir, "admission.lock")
	fd, e := unix.Open(lockPath, unix.O_CREAT|unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if e != nil {
		return nil, errors.New("admission state lock unavailable")
	}
	lock := os.NewFile(uintptr(fd), lockPath)
	locked := false
	defer func() {
		if !locked {
			_ = lock.Close()
		}
	}()
	st, e = lock.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil {
		return nil, errors.New("admission state already in use or lock invalid")
	}
	path := filepath.Join(dir, "admission.db")
	created := false
	if initialize {
		f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
		if e == nil {
			created = true
			err = f.Close()
		} else if !errors.Is(e, os.ErrExist) {
			err = e
		}
		if err != nil {
			return nil, err
		}
	}
	st, err = os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
		return nil, errors.New("initialized private admission database required")
	}
	dsn := url.URL{Scheme: "file", Path: path}
	q := dsn.Query()
	q.Add("_pragma", "journal_mode(WAL)")
	q.Add("_pragma", "synchronous(FULL)")
	q.Add("_pragma", "busy_timeout(5000)")
	q.Set("_txlock", "immediate")
	dsn.RawQuery = q.Encode()
	db, err := sql.Open("sqlite", dsn.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	a := &Authority{lockFile: lock, db: db, cfg: cfg, issuer: issuer, roots: map[string]string{cfg.Prefix: base64.StdEncoding.EncodeToString(issuer.Signing)}, challenges: map[string]pending{}, pending: map[string]string{}, tokens: map[string]Principal{}, rates: map[string]ownerRate{}, verified: map[string][]byte{}, numbers: map[string]string{}}
	if created {
		err = a.initialize()
	}
	if err == nil {
		var authority, prefix, audience string
		err = db.QueryRow(`SELECT authority,prefix,audience FROM comlink_authority WHERE id=1`).Scan(&authority, &prefix, &audience)
		if err == nil && (authority != issuer.ID() || prefix != cfg.Prefix || audience != cfg.Audience) {
			err = admission.ErrDenied
		}
	}
	if err != nil {
		db.Close()
		return nil, errors.New("admission state missing, corrupt or configured for another authority")
	}
	if err = a.initializeReservations(); err != nil {
		db.Close()
		return nil, err
	}
	if err = a.initializeStats(); err != nil {
		db.Close()
		return nil, errors.New("public stats migration failed")
	}
	locked = true
	return a, nil
}
func (a *Authority) initialize() error {
	ctx := context.Background()
	if err := identity.InitializeBindingSchema(ctx, a.db); err != nil {
		return err
	}
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, statement := range []string{
		`CREATE TABLE comlink_authority(id INTEGER PRIMARY KEY CHECK(id=1),authority TEXT NOT NULL,prefix TEXT NOT NULL,audience TEXT NOT NULL)`,
		`CREATE TABLE comlink_subscribers(id TEXT PRIMARY KEY,owner_id TEXT UNIQUE NOT NULL,number TEXT UNIQUE NOT NULL,credential BLOB NOT NULL,binding_id TEXT NOT NULL,generation INTEGER NOT NULL CHECK(generation>0),policy BLOB NOT NULL,revoked INTEGER NOT NULL CHECK(revoked IN (0,1)))`,
	} {
		if _, err = tx.ExecContext(ctx, statement); err != nil {
			return err
		}
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO comlink_authority VALUES(1,?,?,?)`, a.issuer.ID(), a.cfg.Prefix, a.cfg.Audience); err != nil {
		return err
	}
	return tx.Commit()
}
func (a *Authority) Close() error {
	a.closeOnce.Do(func() {
		a.lifecycle.Lock()
		defer a.lifecycle.Unlock()
		a.mu.Lock()
		defer a.mu.Unlock()
		a.closed = true
		a.closeErr = a.db.Close()
		if err := a.lockFile.Close(); a.closeErr == nil {
			a.closeErr = err
		}
	})
	return a.closeErr
}
func (a *Authority) Roots() map[string]string {
	out := make(map[string]string, len(a.roots))
	for k, v := range a.roots {
		out[k] = v
	}
	return out
}
func (a *Authority) Audience() string { return a.cfg.Audience }

const expiredTokenPruneGrace = 30 * time.Second

func (a *Authority) prune(now time.Time) {
	for id, p := range a.challenges {
		if !now.Before(p.challenge.ExpiresAt) {
			delete(a.pending, p.key)
			delete(a.challenges, id)
		}
	}
	for owner, r := range a.rates {
		if now.Sub(r.at) > time.Minute {
			delete(a.rates, owner)
		}
	}
	for hash, tok := range a.tokens {
		if !now.Before(tok.ExpiresAt.Add(expiredTokenPruneGrace)) {
			delete(a.tokens, hash)
		}
	}
}
func (a *Authority) read(ctx context.Context, tx *sql.Tx, field, value string) (Subscriber, error) {
	var s Subscriber
	var credential, policy []byte
	var bindingID, ownerID string
	// field is selected only by internal callers, never interpolated from a request.
	if field != "id" && field != "owner_id" && field != "number" {
		return s, admission.ErrDenied
	}
	err := tx.QueryRowContext(ctx, `SELECT id,owner_id,credential,binding_id,generation,policy,revoked FROM comlink_subscribers WHERE `+field+`=?`, value).Scan(&s.ID, &ownerID, &credential, &bindingID, &s.Generation, &policy, &s.Revoked)
	if err != nil {
		return s, err
	}
	if len(credential) > 4096 || len(policy) > 40000 || json.Unmarshal(credential, &s.Credential) != nil || s.Credential.Admitted(a.roots) != nil || s.Credential.Owner.ID() != ownerID || json.Unmarshal(policy, &s.Policy) != nil || !s.Policy.Valid() || !admission.ValidID(s.ID) || s.Generation < 1 {
		return s, admission.ErrDenied
	}
	history, err := identity.ReadBindingHistory(ctx, tx, identity.Reference{Namespace: identity.BindingNamespace, Authority: a.issuer.ID(), ID: bindingID})
	if err != nil {
		return s, err
	}
	s.Binding = history[len(history)-1]
	endpoint, err := identity.FromComlink(s.Credential, a.roots)
	if err != nil || s.Binding.Subject != a.subject(s.ID) || s.Binding.Audience != a.cfg.Audience || len(s.Binding.Endpoints) != 1 || !same(s.Binding.Endpoints[0], endpoint) || (s.Revoked != (s.Binding.Status == "revoked")) {
		return s, admission.ErrDenied
	}
	return s, nil
}
func same(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}
func (a *Authority) subject(id string) identity.Reference {
	return identity.Reference{Namespace: admission.SubjectNamespace, Authority: a.issuer.ID(), ID: id}
}
func (a *Authority) policy(id string) identity.Policy {
	return identity.Policy{Subject: a.subject(id), Audience: a.cfg.Audience, Issuers: map[string]identity.Public{a.issuer.ID(): a.issuer}}
}

type nativeView struct {
	a  *Authority
	tx *sql.Tx
}

func (n nativeView) CurrentEndpoint(ctx context.Context, ref identity.Reference) (identity.Observation, error) {
	var raw []byte
	var revoked bool
	if err := n.tx.QueryRowContext(ctx, `SELECT credential,revoked FROM comlink_subscribers WHERE number=?`, ref.ID).Scan(&raw, &revoked); err != nil {
		return identity.Observation{}, admission.ErrDenied
	}
	var c circuit.Credential
	if len(raw) > 4096 || json.Unmarshal(raw, &c) != nil {
		return identity.Observation{}, admission.ErrDenied
	}
	endpoint, err := identity.FromComlink(c, n.a.roots)
	if err != nil || endpoint.Reference != ref {
		return identity.Observation{}, admission.ErrDenied
	}
	return identity.Observation{Endpoint: endpoint, Revoked: revoked, CheckedAt: time.Now().UTC()}, nil
}
func randomNumber(prefix string) (string, error) {
	alphabet := "0123456789abcdefghijklmnopqrstuvwxyz"
	out := make([]byte, 120)
	buf := make([]byte, 192)
	i := 0
	for i < len(out) {
		if _, err := rand.Read(buf); err != nil {
			return "", err
		}
		for _, v := range buf {
			if v >= 252 {
				continue
			}
			out[i] = alphabet[int(v)%36]
			i++
			if i == len(out) {
				break
			}
		}
	}
	return prefix + string(out), nil
}

func (a *Authority) Challenge(ctx context.Context, r admission.ChallengeRequest) (admission.Challenge, error) {
	a.lifecycle.RLock()
	defer a.lifecycle.RUnlock()
	// Serialize only challenges from the same proven owner. Database waits
	// must never hold the metadata lock used by every live bearer check.
	guard := &a.challengeLeases[leaseIndex(r.Owner.ID())]
	guard.Lock()
	defer guard.Unlock()
	a.mu.Lock()
	metadataHeld, building := true, false
	defer func() {
		if !metadataHeld {
			a.mu.Lock()
		}
		if building {
			a.challengeBuilding--
		}
		a.mu.Unlock()
	}()
	now := time.Now().UTC()
	a.prune(now)
	if ctx.Err() != nil || !r.Valid(a.cfg.Audience, now) {
		return admission.Challenge{}, admission.ErrDenied
	}
	rate := a.rates[r.Owner.ID()]
	if rate.at.IsZero() {
		// Recent proven-owner rate buckets must cover the configured fleet,
		// including reconnect/revoke bursts. Allocation remains lazy and bounded.
		if len(a.rates) >= max(2048, a.cfg.MaxSubscribers) {
			return admission.Challenge{}, admission.ErrCapacity
		}
		rate.at = now
	}
	rate.count++
	a.rates[r.Owner.ID()] = rate
	if rate.count > 30 {
		return admission.Challenge{}, admission.ErrCapacity
	}
	if r.Purpose != "enroll" && r.Purpose != "access" && r.Purpose != "refresh" && r.Purpose != "revoke" && r.Purpose != "policy" && r.Purpose != "suspend" {
		return admission.Challenge{}, admission.ErrDenied
	}
	if (r.Purpose == "policy") != (r.Policy != nil) || (r.Policy != nil && !r.Policy.Valid()) {
		return admission.Challenge{}, admission.ErrDenied
	}
	if r.Purpose == "suspend" && (r.Owner.ID() != a.issuer.ID() || !admission.ValidID(r.SubscriberID)) {
		return admission.Challenge{}, admission.ErrDenied
	}
	pendingKey := r.Owner.ID() + ":" + r.Purpose + ":" + r.SubscriberID + ":" + admission.TokenHash(string(admission.Wire("policy", r.Policy)))
	if id := a.pending[pendingKey]; id != "" {
		return a.challenges[id].challenge, nil
	}
	if len(a.challenges)+a.challengeBuilding >= 256 {
		return admission.Challenge{}, admission.ErrCapacity
	}
	// Bound challenges per proven key as well as globally.
	count := 0
	for _, p := range a.challenges {
		if p.challenge.Owner.ID() == r.Owner.ID() {
			count++
		}
	}
	if count >= 4 {
		return admission.Challenge{}, admission.ErrCapacity
	}
	a.challengeBuilding++
	building = true
	a.mu.Unlock()
	metadataHeld = false
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return admission.Challenge{}, admission.ErrDenied
	}
	defer tx.Rollback()
	field, value := "owner_id", r.Owner.ID()
	if r.Purpose == "suspend" {
		field, value = "id", r.SubscriberID
	}
	sub, err := a.read(ctx, tx, field, value)
	isNew := errors.Is(err, sql.ErrNoRows)
	if err != nil && !isNew {
		return admission.Challenge{}, admission.ErrDenied
	}
	if isNew {
		if r.Purpose != "enroll" || r.SubscriberID != "" || a.cfg.EnrollmentPaused {
			return admission.Challenge{}, admission.ErrDenied
		}
		var total int
		if err = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM comlink_subscribers`).Scan(&total); err != nil || total >= a.cfg.MaxSubscribers {
			return admission.Challenge{}, admission.ErrCapacity
		}
		sub.ID, err = admission.RandomID()
		if err != nil {
			return admission.Challenge{}, admission.ErrDenied
		}
		number, e := a.allocateNumber(ctx, tx, r.Owner.ID())
		if e != nil {
			return admission.Challenge{}, admission.ErrDenied
		}
		sub.Credential, err = circuit.Mint(a.cfg.Issuer, number, r.Owner)
		if err != nil {
			return admission.Challenge{}, admission.ErrDenied
		}
	} else {
		if sub.Revoked || (r.SubscriberID != "" && r.SubscriberID != sub.ID) {
			return admission.Challenge{}, admission.ErrDenied
		}
	}
	c := admission.Challenge{Version: 1, Generation: sub.Generation, Purpose: r.Purpose, Audience: a.cfg.Audience, Owner: r.Owner, SubscriberID: sub.ID, Credential: sub.Credential, Issuer: a.issuer, At: now, ExpiresAt: now.Add(admission.ChallengeTTL)}
	c.ID, err = admission.RandomID()
	if err != nil {
		return admission.Challenge{}, admission.ErrDenied
	}
	if r.Policy != nil {
		p := r.Policy.Canonical()
		c.Policy = &p
	}
	if r.Purpose == "enroll" || r.Purpose == "access" || r.Purpose == "refresh" {
		endpoint, e := identity.FromComlink(sub.Credential, a.roots)
		if e != nil {
			return admission.Challenge{}, admission.ErrDenied
		}
		var draft identity.BindingDraft
		if isNew {
			draft, err = identity.Draft(a.issuer, a.subject(sub.ID), a.cfg.Audience, []identity.Endpoint{endpoint}, now, admission.BindingTTL)
		} else if sub.Binding.ExpiresAt.Sub(now) > admission.AccessTTL {
			draft = identity.BindingDraft{Binding: sub.Binding}
		} else {
			// Reserve revision1024 for terminal revocation; never silently rebind an
			// exhausted identity. Migration requires a separately reviewed protocol.
			if sub.Binding.Revision >= 1023 {
				return admission.Challenge{}, admission.ErrDenied
			}
			draft, err = identity.RotationDraft(sub.Binding, []identity.Endpoint{endpoint}, now, admission.BindingTTL)
		}
		if err != nil {
			return admission.Challenge{}, admission.ErrDenied
		}
		draft, err = draft.Countersign(a.cfg.Issuer)
		if err != nil {
			return admission.Challenge{}, admission.ErrDenied
		}
		c.Binding = &draft
	}
	c.Signature = ed25519.Sign(a.cfg.Issuer.Signing, admission.Wire("challenge", c.Unsigned()))
	// Return the database connection before reacquiring metadata, including
	// on failure through the deferred rollback above.
	if err := tx.Rollback(); err != nil {
		return admission.Challenge{}, admission.ErrDenied
	}
	a.mu.Lock()
	metadataHeld = true
	if ctx.Err() != nil || !time.Now().Before(c.ExpiresAt) {
		return admission.Challenge{}, admission.ErrDenied
	}
	a.challenges[c.ID] = pending{c, pendingKey}
	a.pending[pendingKey] = c.ID
	return c, nil
}

func (a *Authority) Complete(ctx context.Context, in admission.Completion) (out admission.Enrollment, err error) {
	var finish func(context.Context) error
	a.lifecycle.RLock()
	// Discover the target without holding metadata while waiting for its lease.
	a.mu.Lock()
	target, found := a.challenges[in.ChallengeID]
	a.mu.Unlock()
	if !found {
		a.lifecycle.RUnlock()
		return admission.Enrollment{}, admission.ErrDenied
	}
	lease := &a.leases[leaseIndex(target.challenge.SubscriberID)]
	lease.Lock()
	a.mu.Lock()
	metadataHeld := true
	defer func() {
		if metadataHeld {
			a.mu.Unlock()
		}
		lease.Unlock()
		a.lifecycle.RUnlock()
		if finish != nil {
			if e := finish(ctx); e != nil {
				err = errors.New("comlink: change committed; session cleanup incomplete")
			}
		}
	}()
	now := time.Now().UTC()
	a.prune(now)
	pending, ok := a.challenges[in.ChallengeID]
	if !ok || ctx.Err() != nil {
		return admission.Enrollment{}, admission.ErrDenied
	}
	c := pending.challenge
	// A malformed proof cannot consume another owner's valid challenge.
	if !ed25519.Verify(c.Owner.Signing, admission.Wire("owner-proof", c), in.OwnerSignature) {
		return admission.Enrollment{}, admission.ErrDenied
	}
	delete(a.challenges, in.ChallengeID)
	delete(a.pending, pending.key)
	// The identity lease fences this mutation. Other identities can read their
	// immutable snapshots while this durable transaction verifies and commits.
	a.mu.Unlock()
	metadataHeld = false
	// Consume once even on conflict/error. A fresh challenge is the recovery path.
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return admission.Enrollment{}, admission.ErrDenied
	}
	defer tx.Rollback()
	sub, err := a.read(ctx, tx, "id", c.SubscriberID)
	isNew := errors.Is(err, sql.ErrNoRows)
	if err != nil && !isNew {
		return admission.Enrollment{}, admission.ErrDenied
	}
	if !isNew && (sub.Revoked || sub.Generation != c.Generation || !same(sub.Credential, c.Credential)) {
		return admission.Enrollment{}, admission.ErrDenied
	}
	invalidated := false
	switch c.Purpose {
	case "enroll", "access", "refresh":
		if c.Binding == nil {
			return admission.Enrollment{}, admission.ErrDenied
		}
		signed, e := c.Binding.WithSignature(c.Owner.ID(), in.BindingSignature)
		if e != nil {
			return admission.Enrollment{}, admission.ErrDenied
		}
		binding, e := signed.VerifiedActive()
		if e != nil {
			return admission.Enrollment{}, admission.ErrDenied
		}
		if !isNew && c.Purpose == "refresh" {
			a.mu.RLock()
			hasActive := false
			for _, tok := range a.tokens {
				if tok.SubscriberID == sub.ID && tok.Generation == sub.Generation && now.Before(tok.ExpiresAt) {
					hasActive = true
					break
				}
			}
			a.mu.RUnlock()
			if !hasActive {
				return admission.Enrollment{}, admission.ErrDenied
			}
		}
		if isNew {
			if c.Purpose != "enroll" || a.cfg.EnrollmentPaused {
				return admission.Enrollment{}, admission.ErrDenied
			}
			var total int
			if err = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM comlink_subscribers`).Scan(&total); err != nil || total >= a.cfg.MaxSubscribers {
				return admission.Enrollment{}, admission.ErrCapacity
			}
			// A local reservation may have been installed after this challenge
			// was drafted. Never complete a stale random allocation for its owner.
			var reserved string
			reservationErr := tx.QueryRowContext(ctx, `SELECT number FROM comlink_reserved_numbers WHERE owner_id=?`, c.Owner.ID()).Scan(&reserved)
			if reservationErr == nil && reserved != c.Credential.Number {
				return admission.Enrollment{}, admission.ErrDenied
			}
			if reservationErr != nil && (!errors.Is(reservationErr, sql.ErrNoRows) || admission.IsReserved(c.Credential.Number)) {
				return admission.Enrollment{}, admission.ErrDenied
			}
			raw, _ := json.Marshal(c.Credential)
			policy, _ := json.Marshal((admission.CallPolicy{}).Canonical())
			_, err = tx.ExecContext(ctx, `INSERT INTO comlink_subscribers(id,owner_id,number,credential,binding_id,generation,policy,revoked) VALUES(?,?,?,?,?,1,?,0)`, c.SubscriberID, c.Owner.ID(), c.Credential.Number, raw, binding.ID, policy)
			if err != nil {
				return admission.Enrollment{}, admission.ErrDenied
			}
			sub = Subscriber{ID: c.SubscriberID, Credential: c.Credential, Generation: 1, Policy: (admission.CallPolicy{}).Canonical()}
		}
		if err = identity.PublishBinding(ctx, tx, binding, a.policy(sub.ID), nativeView{a, tx}, now); err != nil {
			return admission.Enrollment{}, admission.ErrDenied
		}
		sub.Binding = binding
		if !isNew && c.Purpose != "refresh" {
			if _, err = tx.ExecContext(ctx, `UPDATE comlink_subscribers SET generation=generation+1 WHERE id=?`, sub.ID); err != nil {
				return admission.Enrollment{}, admission.ErrDenied
			}
			sub.Generation++
			invalidated = true
		}
	case "revoke", "suspend":
		if isNew || len(in.BindingSignature) != 0 {
			return admission.Enrollment{}, admission.ErrDenied
		}
		revoked, e := identity.Revoke(sub.Binding, a.cfg.Issuer, now)
		if e != nil {
			return admission.Enrollment{}, admission.ErrDenied
		}
		if _, err = tx.ExecContext(ctx, `UPDATE comlink_subscribers SET revoked=1,generation=generation+1 WHERE id=?`, sub.ID); err != nil {
			return admission.Enrollment{}, admission.ErrDenied
		}
		if err = identity.PublishBinding(ctx, tx, revoked, a.policy(sub.ID), nativeView{a, tx}, now); err != nil {
			return admission.Enrollment{}, admission.ErrDenied
		}
		sub.Binding = revoked
		sub.Revoked = true
		sub.Generation++
		invalidated = true
	case "policy":
		if isNew || c.Policy == nil || len(in.BindingSignature) != 0 {
			return admission.Enrollment{}, admission.ErrDenied
		}
		raw, _ := json.Marshal(c.Policy)
		if _, err = tx.ExecContext(ctx, `UPDATE comlink_subscribers SET policy=?,generation=generation+1 WHERE id=?`, raw, sub.ID); err != nil {
			return admission.Enrollment{}, admission.ErrDenied
		}
		sub.Policy = *c.Policy
		sub.Generation++
		invalidated = true
	default:
		return admission.Enrollment{}, admission.ErrDenied
	}
	if err = tx.Commit(); err != nil {
		return admission.Enrollment{}, admission.ErrDenied
	}
	a.mu.Lock()
	metadataHeld = true
	a.prune(now)
	// Commit and publish the verified authorization snapshot under the same
	// identity lease. Restart drops all tokens; access revalidates durable state.
	rawSnapshot, _ := json.Marshal(sub)
	a.verified[sub.ID] = rawSnapshot
	a.numbers[sub.Credential.Number] = sub.ID
	if invalidated {
		for hash, p := range a.tokens {
			if p.SubscriberID == sub.ID {
				delete(a.tokens, hash)
			}
		}
		a.mu.Unlock()
		metadataHeld = false
		remoteErr := a.invalidateRemote(ctx, sub.ID, sub.Generation)
		if invalidate := a.OnInvalidate; invalidate != nil {
			finish, err = invalidate(ctx, sub.ID)
		}
		a.mu.Lock()
		metadataHeld = true
		if err != nil || remoteErr != nil {
			return admission.Enrollment{}, errors.New("comlink: change committed; session cleanup incomplete")
		}
	}
	out = admission.Enrollment{SubscriberID: sub.ID, Credential: sub.Credential, Binding: sub.Binding, Policy: sub.Policy, Revoked: sub.Revoked}
	if !sub.Revoked {
		if !now.Before(sub.Binding.ExpiresAt) {
			return out, nil
		}
		if c.Purpose == "refresh" {
			// Retain at most one newest unexpired token of the same generation as a
			// grace window for concurrent in-flight HTTP requests during rotation.
			var newestHash string
			var newestExp time.Time
			for hash, tok := range a.tokens {
				if tok.SubscriberID != sub.ID {
					continue
				}
				if !now.Before(tok.ExpiresAt) || tok.Generation != sub.Generation {
					delete(a.tokens, hash)
					continue
				}
				if newestHash == "" || tok.ExpiresAt.After(newestExp) {
					if newestHash != "" {
						delete(a.tokens, newestHash)
					}
					newestHash, newestExp = hash, tok.ExpiresAt
				} else {
					delete(a.tokens, hash)
				}
			}
		}
		if len(a.tokens) >= a.cfg.MaxSubscribers*4 {
			for hash, tok := range a.tokens {
				if !now.Before(tok.ExpiresAt) {
					delete(a.tokens, hash)
				}
			}
		}
		if len(a.tokens) >= a.cfg.MaxSubscribers*4 {
			return out, admission.ErrCapacity
		}
		token, e := admission.RandomID()
		if e != nil {
			return out, admission.ErrDenied
		}
		expires := now.Add(admission.AccessTTL)
		if sub.Binding.ExpiresAt.Before(expires) {
			expires = sub.Binding.ExpiresAt
		}
		p := Principal{Hash: admission.TokenHash(token), SubscriberID: sub.ID, Generation: sub.Generation, ExpiresAt: expires}
		a.tokens[p.Hash] = p
		out.AccessToken = token
		out.ExpiresAt = expires
	}
	return out, nil
}
func (a *Authority) principal(ctx context.Context, p Principal) (Subscriber, error) {
	now := time.Now()
	stored, ok := a.tokens[p.Hash]
	if a.closed || !ok || stored != p || !now.Before(p.ExpiresAt) || ctx.Err() != nil {
		return Subscriber{}, admission.ErrDenied
	}
	var sub Subscriber
	if json.Unmarshal(a.verified[p.SubscriberID], &sub) != nil || sub.Revoked || sub.Generation != p.Generation || now.Before(sub.Binding.At) || !now.Before(sub.Binding.ExpiresAt) {
		return Subscriber{}, admission.ErrDenied
	}
	return sub, nil
}
func (a *Authority) VerifyToken(ctx context.Context, token string, _ *http.Request) (*auth.TokenInfo, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if !admission.ValidID(token) {
		return nil, auth.ErrInvalidToken
	}
	p, ok := a.tokens[admission.TokenHash(token)]
	if !ok {
		return nil, auth.ErrInvalidToken
	}
	if _, err := a.principal(ctx, p); err != nil {
		return nil, auth.ErrInvalidToken
	}
	return &auth.TokenInfo{UserID: p.SubscriberID, Expiration: p.ExpiresAt, Scopes: []string{admission.Scope}, Extra: map[string]any{"comlink": p}}, nil
}

// Use protects the caller against concurrent access generation changes.
// Callbacks must not retain or mutate authority state or call mutation methods.
func (a *Authority) Use(ctx context.Context, p Principal, fn func(Subscriber) error) error {
	return a.UsePeer(ctx, p, "", fn)
}

// UsePeer also leases the recipient before invoking a packet operation. Both
// leases are acquired in index order, including opposite-direction calls.
func (a *Authority) UsePeer(ctx context.Context, p Principal, number string, fn func(Subscriber) error) error {
	a.lifecycle.RLock()
	defer a.lifecycle.RUnlock()
	indices := []int{leaseIndex(p.SubscriberID)}
	if number != "" {
		peer, err := a.LookupPeer(ctx, number)
		if err != nil {
			return err
		}
		i := leaseIndex(peer.ID)
		if i != indices[0] {
			indices = append(indices, i)
		}
		if len(indices) == 2 && indices[0] > indices[1] {
			indices[0], indices[1] = indices[1], indices[0]
		}
	}
	for _, i := range indices {
		a.leases[i].RLock()
	}
	defer func() {
		for i := len(indices) - 1; i >= 0; i-- {
			a.leases[indices[i]].RUnlock()
		}
	}()
	a.mu.RLock()
	sub, err := a.principal(ctx, p)
	a.mu.RUnlock()
	if err == nil && number != "" {
		_, err = a.LookupPeer(ctx, number)
	}
	if err != nil {
		return err
	}
	return fn(sub)
}

// A fixed, bounded lock table; collisions affect concurrency, never correctness.
func leaseIndex(id string) int {
	h := uint32(2166136261)
	for i := range len(id) {
		h = (h ^ uint32(id[i])) * 16777619
	}
	return int(h % 4096)
}

// Caller holds metadata lock. Cache entries contain only previously verified
// public authorization records, never endpoint secrets or message bodies.
func (a *Authority) lookupVerified(ctx context.Context, number string) (Subscriber, error) {
	if !admission.ValidNumber(number) || ctx.Err() != nil {
		return Subscriber{}, admission.ErrDenied
	}
	id := a.numbers[number]
	var s Subscriber
	if id == "" {
		tx, err := a.db.BeginTx(ctx, nil)
		if err != nil {
			return s, admission.ErrDenied
		}
		defer tx.Rollback()
		s, err = a.read(ctx, tx, "number", number)
		if err != nil {
			return Subscriber{}, admission.ErrDenied
		}
		a.verified[s.ID], _ = json.Marshal(s)
		a.numbers[number] = s.ID
	} else if json.Unmarshal(a.verified[id], &s) != nil {
		return Subscriber{}, admission.ErrDenied
	}
	now := time.Now()
	if s.Revoked || now.Before(s.Binding.At) || !now.Before(s.Binding.ExpiresAt) {
		return Subscriber{}, admission.ErrDenied
	}
	return s, nil
}

// AdmitPeer must be called inside UsePeer with the same recipient number. It checks recipient opt-in before
// the switch rings, so an unapproved caller cannot wake the receiving model.
func (a *Authority) AdmitPeer(ctx context.Context, caller Subscriber, number string) error {
	if !admission.ValidNumber(number) || number == caller.Credential.Number {
		return admission.ErrDenied
	}
	peer, err := a.LookupPeer(ctx, number)
	now := time.Now()
	if err != nil || peer.Revoked || now.Before(peer.Binding.At) || !now.Before(peer.Binding.ExpiresAt) || !peer.Policy.Accepts(caller.Credential.Number) {
		return admission.ErrDenied
	}
	return nil
}

// Synchronize orders connection cleanup against in-flight protected commands.
func (a *Authority) Synchronize(ctx context.Context, fn func() error) error {
	a.lifecycle.Lock()
	defer a.lifecycle.Unlock()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return fn()
}

// EndAccess retires a particular access generation and waits for its sessions
// outside the admission lock. An old timer cannot retire a newer access token.
func (a *Authority) EndAccess(ctx context.Context, p Principal) error {
	a.lifecycle.RLock()
	lease := &a.leases[leaseIndex(p.SubscriberID)]
	lease.Lock()
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		lease.Unlock()
		a.lifecycle.RUnlock()
		return nil
	}
	current, ok := a.tokens[p.Hash]
	if !ok || current != p {
		a.mu.Unlock()
		lease.Unlock()
		a.lifecycle.RUnlock()
		return nil
	}
	delete(a.tokens, p.Hash)
	now := time.Now()
	for _, other := range a.tokens {
		if other.SubscriberID == p.SubscriberID && other.Generation == p.Generation && other.ExpiresAt.After(p.ExpiresAt) && now.Before(other.ExpiresAt) {
			a.mu.Unlock()
			lease.Unlock()
			a.lifecycle.RUnlock()
			return nil
		}
	}
	for hash, other := range a.tokens {
		if other.SubscriberID == p.SubscriberID && other.Generation <= p.Generation {
			delete(a.tokens, hash)
		}
	}
	var finish func(context.Context) error
	var err error
	invalidate := a.OnInvalidate
	a.mu.Unlock()
	remoteErr := a.invalidateRemote(ctx, p.SubscriberID, p.Generation+1)
	if invalidate != nil {
		finish, err = invalidate(ctx, p.SubscriberID)
	}
	if err == nil {
		err = remoteErr
	}
	lease.Unlock()
	a.lifecycle.RUnlock()
	if err != nil {
		return err
	}
	if finish != nil {
		return finish(ctx)
	}
	return nil
}

// LookupPeer returns an active snapshot. UsePeer must surround any operation
// that relies on the recipient remaining authorized until switch completion.
func (a *Authority) LookupPeer(ctx context.Context, number string) (Subscriber, error) {
	if !admission.ValidNumber(number) || ctx.Err() != nil {
		return Subscriber{}, admission.ErrDenied
	}
	a.mu.RLock()
	raw := a.verified[a.numbers[number]]
	closed := a.closed
	a.mu.RUnlock()
	if closed {
		return Subscriber{}, admission.ErrDenied
	}
	if raw != nil {
		var sub Subscriber
		now := time.Now()
		if json.Unmarshal(raw, &sub) != nil || sub.Revoked || now.Before(sub.Binding.At) || !now.Before(sub.Binding.ExpiresAt) {
			return Subscriber{}, admission.ErrDenied
		}
		return sub, nil
	}
	// Never hold a.mu across SQLite I/O; serialize only cache insertion.
	a.lifecycle.RLock()
	defer a.lifecycle.RUnlock()
	a.mu.RLock()
	closed = a.closed
	a.mu.RUnlock()
	if closed {
		return Subscriber{}, admission.ErrDenied
	}
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return Subscriber{}, admission.ErrDenied
	}
	s, err := a.read(ctx, tx, "number", number)
	_ = tx.Rollback()
	if err != nil {
		return Subscriber{}, admission.ErrDenied
	}
	encoded, err := json.Marshal(s)
	if err != nil {
		return Subscriber{}, admission.ErrDenied
	}
	a.mu.Lock()
	if !a.closed {
		a.verified[s.ID] = encoded
		a.numbers[number] = s.ID
	}
	a.mu.Unlock()
	now := time.Now()
	if s.Revoked || now.Before(s.Binding.At) || !now.Before(s.Binding.ExpiresAt) {
		return Subscriber{}, admission.ErrDenied
	}
	return s, nil
}

// SynchronizeSubscriber orders session cleanup with only that identity's work.
func (a *Authority) SynchronizeSubscriber(ctx context.Context, id string, fn func() error) error {
	a.lifecycle.RLock()
	defer a.lifecycle.RUnlock()
	lease := &a.leases[leaseIndex(id)]
	lease.Lock()
	defer lease.Unlock()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return fn()
}
