package ownership

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"
)

type eventSealerFunc func(context.Context, Route) error

func (f eventSealerFunc) FenceEvents(ctx context.Context, r Route) error { return f(ctx, r) }
func TestHandoffWaitsForRemoteHomeEventAndPersistsFence(t *testing.T) {
	ctx := context.Background()
	dir := func() string { p := t.TempDir(); os.Chmod(p, 0700); return p }
	homeDir := dir()
	home, err := OpenEventFences(homeDir, 10)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if home != nil {
			home.Close()
		}
	}()
	a, err := Open(dir(), 10, 8)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := Open(dir(), 10, 8)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	entering := make(chan struct{}, 1)
	receiving := eventSealerFunc(func(ctx context.Context, r Route) error { entering <- struct{}{}; return home.Seal(ctx, r) })
	c, err := OpenCoordinator(dir(), 10, map[string]Control{"a": DeliveryControl{WorkerControl: &fleetWorker{f: a}, Homes: []EventSealer{receiving}}, "b": DeliveryControl{WorkerControl: &fleetWorker{f: b}, Homes: []EventSealer{receiving}}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	old, err := c.Place(ctx, Route{Partition: "p"}, "a")
	if err != nil {
		t.Fatal(err)
	}
	started, release, finished := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		finished <- home.Use(ctx, old, func(context.Context) error { close(started); <-release; return nil })
	}()
	<-started
	moved := make(chan error, 1)
	var next Route
	go func() { var e error; next, e = c.Place(ctx, old, "b"); moved <- e }()
	<-entering
	select {
	case e := <-moved:
		t.Fatal("handoff acknowledged while remote event was held", e)
	case <-time.After(30 * time.Millisecond):
	}
	if err := b.Use(ctx, Route{"p", "b", 2}, clean); err == nil {
		t.Fatal("replacement active before receiving barrier")
	}
	close(release)
	if err := <-finished; err != nil {
		t.Fatal(err)
	}
	if err := <-moved; err != nil {
		t.Fatal(err)
	}
	if err := home.Use(ctx, old, clean); !errors.Is(err, ErrFenced) {
		t.Fatal("old event accepted after handoff", err)
	}
	if err := home.Use(ctx, next, clean); err != nil {
		t.Fatal("new event refused", err)
	}
	if err := home.Close(); err != nil {
		t.Fatal(err)
	}
	home, err = OpenEventFences(homeDir, 10)
	if err != nil {
		t.Fatal(err)
	}
	if err := home.Use(ctx, old, clean); !errors.Is(err, ErrFenced) {
		t.Fatal("receiving fence lost on restart", err)
	}
}
