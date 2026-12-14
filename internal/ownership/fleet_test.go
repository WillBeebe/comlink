package ownership

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
)

type fleetWorker struct {
	f           *Fences
	mu          sync.Mutex
	floor       int64
	unreachable bool
	failFloor   bool
}

func (w *fleetWorker) Seal(ctx context.Context, r Route) error {
	w.mu.Lock()
	dead := w.unreachable
	w.mu.Unlock()
	if dead {
		return ErrFenced
	}
	return w.f.Seal(ctx, r, clean)
}
func (w *fleetWorker) Activate(ctx context.Context, r Route) error {
	return w.f.Activate(ctx, r, clean)
}
func (w *fleetWorker) Invalidate(_ context.Context, in Invalidation) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.failFloor {
		return errors.New("floor unavailable")
	}
	w.floor = max(w.floor, in.Minimum)
	return nil
}
func TestFleetMembershipBarriersAndRepeatedCycles(t *testing.T) {
	ctx := context.Background()
	dir := func() string { p := t.TempDir(); os.Chmod(p, 0700); return p }
	nodes := map[string]WorkerControl{}
	controls := map[string]Control{}
	workers := map[string]*fleetWorker{}
	for _, id := range []string{"a", "b", "c"} {
		f, e := Open(dir(), 1024, 8)
		if e != nil {
			t.Fatal(e)
		}
		defer f.Close()
		w := &fleetWorker{f: f}
		nodes[id] = w
		controls[id] = w
		workers[id] = w
	}
	state := dir()
	c, e := OpenCoordinator(state, 1024, controls)
	if e != nil {
		t.Fatal(e)
	}
	defer func() { c.Close() }()
	fleet, e := OpenFleet(c, nodes)
	if e != nil {
		t.Fatal(e)
	}
	if e = fleet.Join(ctx, "a"); e != nil {
		t.Fatal(e)
	}
	number := "fleet001" + strings.Repeat("a", 120)
	partition := CircuitPartition(number)
	old, e := fleet.Lookup(ctx, partition)
	if e != nil {
		t.Fatal(e)
	}
	if e = fleet.Invalidate(ctx, Invalidation{"home", number, 7}); e != nil {
		t.Fatal(e)
	}
	workers["b"].failFloor = true
	if e = fleet.Join(ctx, "b"); e == nil {
		t.Fatal("uncaught-up worker admitted")
	}
	if r, e := fleet.Lookup(ctx, partition); e != nil || r != old {
		t.Fatal("failed join changed placement", e)
	}
	workers["b"].failFloor = false
	if e = fleet.Join(ctx, "b"); e != nil || workers["b"].floor != 7 {
		t.Fatal("new worker missed revoked generation", e)
	}
	workers["a"].unreachable = true
	if e = fleet.Drain(ctx, "a"); e == nil {
		t.Fatal("unreachable owner considered removable")
	}
	if _, e = fleet.Lookup(ctx, partition); e == nil {
		t.Fatal("new calls routed to draining owner")
	}
	if e = workers["b"].f.Use(ctx, Route{partition, "b", old.Epoch + 1}, clean); e == nil {
		t.Fatal("replacement activated before old fence")
	}
	workers["a"].unreachable = false
	if e = fleet.Drain(ctx, "a"); e != nil {
		t.Fatal(e)
	}
	next, e := fleet.Lookup(ctx, partition)
	if e != nil || next.Owner != "b" || next.Epoch <= old.Epoch {
		t.Fatal(next, e)
	}
	if e = workers["a"].f.Use(ctx, old, clean); e == nil {
		t.Fatal("retired owner accepted old route")
	}
	// The same stopped/retained instance can rejoin and drain repeatedly. Its
	// earlier ownership was durably sealed; no new endpoint identity is invented.
	for range 3 {
		if e = fleet.Join(ctx, "a"); e != nil {
			t.Fatal(e)
		}
		if e = fleet.Rebalance(ctx); e != nil {
			t.Fatal(e)
		}
		if e = fleet.Drain(ctx, "a"); e != nil {
			t.Fatal(e)
		}
	}
	if e = fleet.Drain(ctx, "b"); e == nil {
		t.Fatal("last capacity removed")
	}
	if e = c.Close(); e != nil {
		t.Fatal(e)
	}
	c, e = OpenCoordinator(state, 1024, controls)
	if e != nil {
		t.Fatal(e)
	}
	fleet, e = OpenFleet(c, nodes)
	if e != nil {
		t.Fatal(e)
	}
	if e = fleet.Join(ctx, "c"); e != nil || workers["c"].floor != 7 {
		t.Fatal("coordinator restart lost bootstrap floor", e)
	}
}

func (w *fleetWorker) Ready(context.Context) error {
	if w.unreachable {
		return ErrFenced
	}
	return nil
}
