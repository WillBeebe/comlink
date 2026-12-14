package ownership

import (
	"context"
	"database/sql"
	"errors"
	"math"
)

// Control is an authenticated connection to one owner. Seal must durably fence
// even a not-yet-seen epoch, so delayed activation cannot undo a handoff.
type Control interface {
	Seal(context.Context, Route) error
	Activate(context.Context, Route) error
}

// Coordinator is a single-writer, durable directory. Its disk must stay with
// this writer: an independent replica/stale restore is not a safe failover.
// Control RPCs serialize per partition, never across unrelated partitions.
type Coordinator struct {
	store  *Fences
	owners map[string]Control
}
type Placement struct {
	Route  Route  `json:"route"`
	Phase  string `json:"phase"`
	Target string `json:"target,omitempty"`
}

func OpenCoordinator(dir string, maxPartitions int, owners map[string]Control) (*Coordinator, error) {
	if len(owners) == 0 {
		return nil, ErrFenced
	}
	peers := make(map[string]Control, len(owners))
	for id, p := range owners {
		if !validID.MatchString(id) || p == nil {
			return nil, ErrFenced
		}
		peers[id] = p
	}
	f, err := Open(dir, maxPartitions, 1)
	if err != nil {
		return nil, err
	}
	if _, err = f.db.Exec(`CREATE TABLE IF NOT EXISTS owner_directory(partition TEXT PRIMARY KEY,owner TEXT NOT NULL,epoch INTEGER NOT NULL,phase TEXT NOT NULL CHECK(phase IN ('active','draining','fenced','activating')),target TEXT NOT NULL)`); err != nil {
		f.Close()
		return nil, err
	}
	rows, err := f.db.Query(`SELECT partition,owner,epoch,phase,target FROM owner_directory`)
	if err != nil {
		f.Close()
		return nil, err
	}
	var loadErr error
	for rows.Next() {
		var p Placement
		if err = rows.Scan(&p.Route.Partition, &p.Route.Owner, &p.Route.Epoch, &p.Phase, &p.Target); err != nil {
			loadErr = err
			break
		}
		if !validPlacement(p, peers) {
			loadErr = ErrFenced
			break
		}
		if _, err = f.get(p.Route.Partition, true); err != nil {
			loadErr = err
			break
		}
	}
	if loadErr == nil {
		loadErr = rows.Err()
	}
	rows.Close()
	if loadErr != nil {
		f.Close()
		return nil, loadErr
	}
	return &Coordinator{f, peers}, nil
}
func (c *Coordinator) Close() error { return c.store.Close() }
func (c *Coordinator) read(ctx context.Context, id string) (Placement, error) {
	p := Placement{Route: Route{Partition: id}}
	err := c.store.db.QueryRowContext(ctx, `SELECT owner,epoch,phase,target FROM owner_directory WHERE partition=?`, id).Scan(&p.Route.Owner, &p.Route.Epoch, &p.Phase, &p.Target)
	if err == nil && !validPlacement(p, c.owners) {
		return Placement{}, ErrFenced
	}
	return p, err
}
func (c *Coordinator) save(ctx context.Context, p Placement) error {
	_, err := c.store.db.ExecContext(ctx, `INSERT INTO owner_directory(partition,owner,epoch,phase,target) VALUES(?,?,?,?,?) ON CONFLICT(partition) DO UPDATE SET owner=excluded.owner,epoch=excluded.epoch,phase=excluded.phase,target=excluded.target`, p.Route.Partition, p.Route.Owner, p.Route.Epoch, p.Phase, p.Target)
	return err
}

// Lookup never publishes an in-progress placement. Routing caches still must
// carry its epoch to the receiving fence; lookup alone is not a delivery grant.
func (c *Coordinator) Lookup(ctx context.Context, id string) (Route, error) {
	if !validID.MatchString(id) {
		return Route{}, ErrFenced
	}
	f := c.store
	f.lifecycle.RLock()
	defer f.lifecycle.RUnlock()
	if f.closed {
		return Route{}, ErrFenced
	}
	p, err := c.read(ctx, id)
	if err != nil || p.Phase != "active" {
		return Route{}, ErrFenced
	}
	return p.Route, nil
}

// Place creates a partition or moves the exact expected active route. A zero
// expected epoch means create-only. Resume uses the persisted target instead.
func (c *Coordinator) Place(ctx context.Context, expected Route, target string) (Route, error) {
	if !validID.MatchString(expected.Partition) || c.owners[target] == nil {
		return Route{}, ErrFenced
	}
	f := c.store
	f.lifecycle.RLock()
	defer f.lifecycle.RUnlock()
	if f.closed {
		return Route{}, ErrFenced
	}
	gate, err := f.get(expected.Partition, true)
	if err != nil {
		return Route{}, err
	}
	gate.mu.Lock()
	defer gate.mu.Unlock()
	p, err := c.read(ctx, expected.Partition)
	if errors.Is(err, sql.ErrNoRows) {
		if expected.Epoch != 0 || expected.Owner != "" {
			return Route{}, ErrFenced
		}
		p = Placement{Route: expected, Phase: "fenced", Target: target}
	} else {
		if err != nil {
			return Route{}, err
		}
		if p.Phase != "active" || p.Route != expected {
			return Route{}, ErrFenced
		}
		p.Phase = "draining"
		p.Target = target
	}
	if err = c.save(ctx, p); err != nil {
		return Route{}, err
	}
	return c.drive(ctx, p)
}

// Resume is safe after any RPC/commit ambiguity. In particular an uncertain
// activation is sealed before consuming a higher epoch, never retried blindly.
func (c *Coordinator) Resume(ctx context.Context, id string) (Route, error) {
	if !validID.MatchString(id) {
		return Route{}, ErrFenced
	}
	f := c.store
	f.lifecycle.RLock()
	defer f.lifecycle.RUnlock()
	if f.closed {
		return Route{}, ErrFenced
	}
	gate, err := f.get(id, false)
	if err != nil {
		return Route{}, err
	}
	gate.mu.Lock()
	defer gate.mu.Unlock()
	p, err := c.read(ctx, id)
	if err != nil {
		return Route{}, err
	}
	if p.Phase == "active" {
		return p.Route, nil
	}
	return c.drive(ctx, p)
}
func (c *Coordinator) drive(ctx context.Context, p Placement) (Route, error) {
	if p.Phase == "draining" || p.Phase == "activating" {
		if !p.Route.valid() || c.owners[p.Route.Owner] == nil {
			return Route{}, ErrFenced
		}
		if err := c.owners[p.Route.Owner].Seal(ctx, p.Route); err != nil {
			return Route{}, err
		}
		p.Phase = "fenced"
		if err := c.save(ctx, p); err != nil {
			return Route{}, err
		}
	}
	if p.Phase != "fenced" || c.owners[p.Target] == nil || p.Route.Epoch == math.MaxInt64 {
		return Route{}, ErrFenced
	}
	p.Route.Owner = p.Target
	p.Route.Epoch++
	p.Phase = "activating"
	if err := c.save(ctx, p); err != nil {
		return Route{}, err
	}
	if err := c.owners[p.Target].Activate(ctx, p.Route); err != nil {
		return Route{}, err
	}
	p.Phase = "active"
	p.Target = ""
	if err := c.save(ctx, p); err != nil {
		return Route{}, err
	}
	return p.Route, nil
}

// Seal persists an inactive epoch even when its activation RPC has not arrived.
// It is idempotent, but never seals a newer epoch using a stale command.
func (f *Fences) Seal(ctx context.Context, r Route, discard func(context.Context) error) error {
	if !r.valid() || discard == nil {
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
	if p.route.Epoch > r.Epoch || (p.route.Epoch == r.Epoch && p.route.Owner != r.Owner) {
		return ErrFenced
	}
	p.active = false
	p.route = r
	if _, err = f.db.ExecContext(ctx, `INSERT INTO owner_epochs(partition,owner,epoch) VALUES(?,?,?) ON CONFLICT(partition) DO UPDATE SET owner=excluded.owner,epoch=excluded.epoch WHERE excluded.epoch>=owner_epochs.epoch`, r.Partition, r.Owner, r.Epoch); err != nil {
		return err
	}
	return discard(ctx)
}

func validPlacement(p Placement, owners map[string]Control) bool {
	if !validID.MatchString(p.Route.Partition) {
		return false
	}
	switch p.Phase {
	case "active":
		return p.Route.valid() && owners[p.Route.Owner] != nil && p.Target == ""
	case "draining", "activating":
		return p.Route.valid() && owners[p.Route.Owner] != nil && owners[p.Target] != nil
	case "fenced":
		return owners[p.Target] != nil && ((p.Route.Owner == "" && p.Route.Epoch == 0) || (p.Route.valid() && owners[p.Route.Owner] != nil))
	default:
		return false
	}
}
