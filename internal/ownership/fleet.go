package ownership

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sort"
	"sync"
)

// WorkerControl is a pre-authorized instance identity. A retired identity must
// never be reused on a second live machine, even if its DNS name is unchanged.
type WorkerControl interface {
	Ready(context.Context) error
	Control
	Revoker
}

// Fleet manages disposable workers around the durable coordinator. Membership
// mutation is exclusive with revocation fanout. Packet delivery never takes it.
// Cloud autoscalers must wait for Drain before terminating a worker.
type Fleet struct {
	coordinator *Coordinator
	members     sync.RWMutex
	nodes       map[string]WorkerControl
	states      map[string]string
	subjects    [4096]sync.Mutex
}

func OpenFleet(c *Coordinator, nodes map[string]WorkerControl) (*Fleet, error) {
	if c == nil || len(nodes) == 0 {
		return nil, ErrFenced
	}
	f := &Fleet{coordinator: c, nodes: map[string]WorkerControl{}, states: map[string]string{}}
	for id, n := range nodes {
		if n == nil || c.owners[id] == nil {
			return nil, ErrFenced
		}
		f.nodes[id] = n
	}
	_, err := c.store.db.Exec(`CREATE TABLE IF NOT EXISTS fleet_nodes(owner TEXT PRIMARY KEY,state TEXT NOT NULL CHECK(state IN ('joining','active','draining','retired'))); CREATE TABLE IF NOT EXISTS fleet_floors(owner TEXT NOT NULL,number TEXT NOT NULL,minimum INTEGER NOT NULL CHECK(minimum>0),PRIMARY KEY(owner,number))`)
	if err != nil {
		return nil, err
	}
	rows, err := c.store.db.Query(`SELECT owner,state FROM fleet_nodes`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id, state string
		if err = rows.Scan(&id, &state); err != nil {
			return nil, err
		}
		if f.nodes[id] == nil {
			return nil, ErrFenced
		}
		f.states[id] = state
	}
	return f, rows.Err()
}
func (f *Fleet) set(ctx context.Context, id, state string) error {
	_, err := f.coordinator.store.db.ExecContext(ctx, `INSERT INTO fleet_nodes(owner,state) VALUES(?,?) ON CONFLICT(owner) DO UPDATE SET state=excluded.state`, id, state)
	if err == nil {
		f.states[id] = state
	}
	return err
}

// Join establishes a complete revocation barrier before any placement can name
// the worker. Its private listener must already serve authenticated control RPCs.
func (f *Fleet) Join(ctx context.Context, id string) error {
	f.members.Lock()
	defer f.members.Unlock()
	if f.nodes[id] == nil {
		return ErrFenced
	}
	if f.states[id] == "active" {
		return nil
	}
	if f.states[id] == "draining" {
		return ErrFenced
	}
	if err := f.nodes[id].Ready(ctx); err != nil {
		return err
	}
	if err := f.set(ctx, id, "joining"); err != nil {
		return err
	}
	rows, err := f.coordinator.store.db.QueryContext(ctx, `SELECT owner,number,minimum FROM fleet_floors`)
	if err != nil {
		return err
	}
	var floors []Invalidation
	for rows.Next() {
		var in Invalidation
		if err = rows.Scan(&in.Owner, &in.Number, &in.Minimum); err != nil {
			rows.Close()
			return err
		}
		floors = append(floors, in)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	for _, in := range floors {
		if err = f.nodes[id].Invalidate(ctx, in); err != nil {
			return err
		}
	}
	// A joining worker may be resuming after a crash. Re-arm any retained
	// placement only by sealing and advancing its epoch, never by replaying it.
	rows, err = f.coordinator.store.db.QueryContext(ctx, `SELECT partition FROM owner_directory WHERE owner=? OR target=?`, id, id)
	if err != nil {
		return err
	}
	var partitions []string
	for rows.Next() {
		var p string
		if err = rows.Scan(&p); err != nil {
			rows.Close()
			return err
		}
		partitions = append(partitions, p)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	for _, p := range partitions {
		r, e := f.coordinator.Lookup(ctx, p)
		if e != nil {
			r, e = f.coordinator.Resume(ctx, p)
		}
		if e != nil {
			return e
		}
		if r.Owner == id {
			if _, e = f.coordinator.Place(ctx, r, id); e != nil {
				return e
			}
		}
	}
	return f.set(ctx, id, "active")
}

// Invalidate is called only after the private handler authenticates the issuing
// home and validates its number namespace. Metadata is durable before fanout.
func (f *Fleet) Invalidate(ctx context.Context, in Invalidation) error {
	if !validID.MatchString(in.Owner) || CircuitPartition(in.Number) == "" || in.Minimum < 1 {
		return ErrFenced
	}
	f.members.RLock()
	defer f.members.RUnlock()
	guard := &f.subjects[stripe(subject(in.Owner, in.Number))]
	guard.Lock()
	defer guard.Unlock()
	_, err := f.coordinator.store.db.ExecContext(ctx, `INSERT INTO fleet_floors(owner,number,minimum) VALUES(?,?,?) ON CONFLICT(owner,number) DO UPDATE SET minimum=max(minimum,excluded.minimum)`, in.Owner, in.Number, in.Minimum)
	if err != nil {
		return err
	}
	var first error
	// Workers are bounded by configured instance identities; retain all failures.
	for id, state := range f.states {
		if state == "active" || state == "draining" {
			if err = f.nodes[id].Invalidate(ctx, in); err != nil && first == nil {
				first = err
			}
		}
	}
	return first
}
func (f *Fleet) choose(partition, exclude string) string {
	best, key := "", ""
	for id, state := range f.states {
		if state != "active" || id == exclude {
			continue
		}
		h := sha256.Sum256([]byte(partition + "\x00" + id))
		v := hex.EncodeToString(h[:])
		if best == "" || v > key {
			best, key = id, v
		}
	}
	return best
}

// Lookup lazily places fixed virtual partitions. Existing calls retain their
// exact route; scale-in refuses new dials until their partition is transferred.
func (f *Fleet) Lookup(ctx context.Context, partition string) (Route, error) {
	f.members.RLock()
	defer f.members.RUnlock()
	r, err := f.coordinator.Lookup(ctx, partition)
	if err == nil {
		if f.states[r.Owner] != "active" {
			return Route{}, ErrFenced
		}
		return r, nil
	}
	owner := f.choose(partition, "")
	if owner == "" {
		return Route{}, ErrCapacity
	}
	r, err = f.coordinator.Place(ctx, Route{Partition: partition}, owner)
	if err != nil { // Another first dial may have placed it while this request waited.
		r, err = f.coordinator.Lookup(ctx, partition)
		if err == nil && f.states[r.Owner] != "active" {
			return Route{}, ErrFenced
		}
	}
	return r, err
}

// Drain seals every owned partition before reporting the node removable. Each
// seal closes live calls; this version does not migrate encrypted live state.
// A failed seal leaves the node draining and MUST block cloud termination.
func (f *Fleet) Drain(ctx context.Context, id string) error {
	f.members.Lock()
	defer f.members.Unlock()
	if f.states[id] == "retired" {
		return nil
	}
	if f.states[id] != "active" && f.states[id] != "draining" {
		return ErrFenced
	}
	if f.choose("capacity-check", id) == "" {
		return errors.New("last worker cannot drain")
	}
	if err := f.set(ctx, id, "draining"); err != nil {
		return err
	}
	rows, err := f.coordinator.store.db.QueryContext(ctx, `SELECT partition FROM owner_directory WHERE owner=? OR target=?`, id, id)
	if err != nil {
		return err
	}
	var partitions []string
	for rows.Next() {
		var p string
		if err = rows.Scan(&p); err != nil {
			rows.Close()
			return err
		}
		partitions = append(partitions, p)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	sort.Strings(partitions)
	for _, p := range partitions {
		r, err := f.coordinator.Lookup(ctx, p)
		if err != nil {
			r, err = f.coordinator.Resume(ctx, p)
		}
		if err != nil {
			return err
		}
		if r.Owner == id {
			if _, err = f.coordinator.Place(ctx, r, f.choose(p, id)); err != nil {
				return err
			}
		}
	}
	return f.set(ctx, id, "retired")
}

// Rebalance moves virtual partitions to the rendezvous-selected active worker.
// Every move uses the same durable seal-before-activate protocol as scale-in.
func (f *Fleet) Rebalance(ctx context.Context) error {
	f.members.Lock()
	defer f.members.Unlock()
	rows, err := f.coordinator.store.db.QueryContext(ctx, `SELECT partition FROM owner_directory`)
	if err != nil {
		return err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	sort.Strings(ids)
	for _, id := range ids {
		r, err := f.coordinator.Lookup(ctx, id)
		if err != nil {
			r, err = f.coordinator.Resume(ctx, id)
		}
		if err != nil {
			return err
		}
		next := f.choose(id, "")
		if next == "" {
			return ErrCapacity
		}
		if next != r.Owner {
			if _, err = f.coordinator.Place(ctx, r, next); err != nil {
				return err
			}
		}
	}
	return nil
}

// Recover marks a restarted worker unavailable until Join repeats its floor
// barrier and advances all retained placement epochs. The instance identity and
// exclusively attached state volume must still identify this same worker.
func (f *Fleet) Recover(ctx context.Context, id string) error {
	f.members.Lock()
	if f.states[id] == "retired" || f.states[id] == "" {
		f.members.Unlock()
		return f.Join(ctx, id)
	}
	if f.states[id] != "active" && f.states[id] != "joining" {
		f.members.Unlock()
		return ErrFenced
	}
	err := f.set(ctx, id, "joining")
	f.members.Unlock()
	if err != nil {
		return err
	}
	return f.Join(ctx, id)
}
