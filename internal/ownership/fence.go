// Package ownership contains owner routing fences. serve-public opens them beside
// admission state and starts inactive after restart. A coordinator, or an explicit
// serve-public --activate, must fence the previous owner before a new epoch.
// Local epochs alone are not consensus.
package ownership

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sync"

	"golang.org/x/sys/unix"
	_ "modernc.org/sqlite"
)

var (
	ErrFenced   = errors.New("owner route fenced")
	ErrCapacity = errors.New("owner route capacity exceeded")
	validID     = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)
)

// Route identifies a logical partition independently of its machine address.
// Epoch is assigned by the ownership coordinator, never by a routing cache.
type Route struct {
	Partition string `json:"partition"`
	Owner     string `json:"owner"`
	Epoch     int64  `json:"epoch"`
}

func (r Route) valid() bool {
	return validID.MatchString(r.Partition) && validID.MatchString(r.Owner) && r.Epoch > 0
}

type partition struct {
	mu     sync.RWMutex
	route  Route
	active bool
	slots  chan struct{}
}

// Fences owns one private metadata database. No packet or live-call state is
// stored. All partitions reopen inactive, including after a clean shutdown.
type Fences struct {
	lifecycle                  sync.RWMutex
	closed                     bool
	mu                         sync.Mutex
	partitions                 map[string]*partition
	db                         *sql.DB
	lock                       *os.File
	maxPartitions, maxInFlight int
}

// Open requires an existing private directory on a local filesystem. Retain it
// across compute replacement; a blank or stale copy cannot prove ownership.
func Open(dir string, maxPartitions, maxInFlight int) (*Fences, error) {
	if maxPartitions < 1 || maxPartitions > 65536 || maxInFlight < 1 || maxInFlight > 65536 {
		return nil, ErrCapacity
	}
	dir, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return nil, ErrFenced
	}
	fd, err := unix.Open(filepath.Join(dir, "ownership.lock"), unix.O_CREAT|unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return nil, err
	}
	lock := os.NewFile(uintptr(fd), "ownership.lock")
	ok := false
	defer func() {
		if !ok {
			lock.Close()
		}
	}()
	st, err = lock.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil {
		return nil, ErrFenced
	}
	path := filepath.Join(dir, "ownership.db")
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err == nil {
		err = file.Close()
	} else if errors.Is(err, os.ErrExist) {
		err = nil
	}
	if err != nil {
		return nil, err
	}
	st, err = os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
		return nil, ErrFenced
	}
	u := url.URL{Scheme: "file", Path: path}
	q := u.Query()
	q.Add("_pragma", "journal_mode(WAL)")
	q.Add("_pragma", "synchronous(FULL)")
	q.Add("_pragma", "busy_timeout(5000)")
	u.RawQuery = q.Encode()
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	defer func() {
		if !ok {
			db.Close()
		}
	}()
	if _, err = db.Exec(`CREATE TABLE IF NOT EXISTS owner_epochs (partition TEXT PRIMARY KEY, owner TEXT NOT NULL, epoch INTEGER NOT NULL CHECK(epoch>0))`); err != nil {
		return nil, err
	}
	rows, err := db.Query(`SELECT partition, owner, epoch FROM owner_epochs`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	f := &Fences{db: db, lock: lock, partitions: make(map[string]*partition), maxPartitions: maxPartitions, maxInFlight: maxInFlight}
	for rows.Next() {
		var r Route
		if err = rows.Scan(&r.Partition, &r.Owner, &r.Epoch); err != nil || !r.valid() || len(f.partitions) >= maxPartitions {
			return nil, ErrFenced
		}
		f.partitions[r.Partition] = &partition{route: r, slots: make(chan struct{}, maxInFlight)}
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	ok = true
	return f, nil
}

func (f *Fences) get(id string, create bool) (*partition, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p := f.partitions[id]
	if p == nil && create {
		if len(f.partitions) >= f.maxPartitions {
			return nil, ErrCapacity
		}
		p = &partition{slots: make(chan struct{}, f.maxInFlight)}
		f.partitions[id] = p
	}
	if p == nil {
		return nil, ErrFenced
	}
	return p, nil
}

// Activate is a trusted control-plane operation, not an HTTP operation. The
// caller MUST have a completed old-owner fence (or independently proven host
// isolation). It never reactivates an epoch, even after restart. The invalidate
// callback must synchronously discard all old calls and delivery queues.
func (f *Fences) Activate(ctx context.Context, r Route, invalidate func(context.Context) error) error {
	if !r.valid() || invalidate == nil {
		return ErrFenced
	}
	f.lifecycle.RLock()
	defer f.lifecycle.RUnlock()
	if f.closed {
		return ErrFenced
	}
	p, err := f.get(r.Partition, true)
	if err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if r.Epoch <= p.route.Epoch {
		return ErrFenced
	}
	p.active = false
	// Consume the epoch before invoking external cleanup. An ambiguous database
	// result or failed cleanup leaves this process closed to delivery.
	p.route = r
	if _, err = f.db.ExecContext(ctx, `INSERT INTO owner_epochs(partition,owner,epoch) VALUES(?,?,?) ON CONFLICT(partition) DO UPDATE SET owner=excluded.owner,epoch=excluded.epoch WHERE excluded.epoch>owner_epochs.epoch`, r.Partition, r.Owner, r.Epoch); err != nil {
		return err
	}
	if err = invalidate(ctx); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	p.active = true
	return nil
}

// Fence waits for already-admitted delivery callbacks, blocks new ones, then
// discards live state. A successful return is the handoff barrier. It is safe
// to retry cleanup for this same route, but not to reactivate its epoch.
func (f *Fences) Fence(ctx context.Context, r Route, invalidate func(context.Context) error) error {
	if !r.valid() || invalidate == nil {
		return ErrFenced
	}
	f.lifecycle.RLock()
	defer f.lifecycle.RUnlock()
	if f.closed {
		return ErrFenced
	}
	p, err := f.get(r.Partition, false)
	if err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.route != r {
		return ErrFenced
	}
	p.active = false
	return invalidate(ctx)
}

// Stored returns the persisted route even when the process is inactive.
func (f *Fences) Stored(partition string) (Route, bool) {
	p, err := f.get(partition, false)
	if err != nil {
		return Route{}, false
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	if !p.route.valid() {
		return Route{}, false
	}
	return p.route, true
}

// Current returns the route only while this process is the active owner.
func (f *Fences) Current(partition string) (Route, bool) {
	p, err := f.get(partition, false)
	if err != nil {
		return Route{}, false
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	if !p.active || !p.route.valid() {
		return Route{}, false
	}
	return p.route, true
}

// Use holds the partition fence through the entire irreversible delivery.
// fn must honor its deadline and must not call Activate, Fence or Close. Do not
// enqueue a detached delivery: that would escape the fence. Circuit order and
// both endpoint authorization leases remain the consumer's responsibility.
func (f *Fences) Use(ctx context.Context, r Route, fn func(context.Context) error) error {
	if !r.valid() || fn == nil {
		return ErrFenced
	}
	f.lifecycle.RLock()
	defer f.lifecycle.RUnlock()
	if f.closed {
		return ErrFenced
	}
	p, err := f.get(r.Partition, false)
	if err != nil {
		return err
	}
	select {
	case p.slots <- struct{}{}:
		defer func() { <-p.slots }()
	default:
		return ErrCapacity
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	if !p.active || p.route != r {
		return ErrFenced
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	return fn(ctx)
}
func (f *Fences) Close() error {
	f.lifecycle.Lock()
	defer f.lifecycle.Unlock()
	if f.closed {
		return nil
	}
	f.closed = true
	err := f.db.Close()
	e := f.lock.Close()
	if err != nil {
		return err
	}
	return e
}
