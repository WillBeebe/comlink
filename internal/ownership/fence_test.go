package ownership

import (
	"context"
	"errors"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func openTest(t *testing.T, dir string) *Fences {
	t.Helper()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	f, err := Open(dir, 8, 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}
func clean(context.Context) error { return nil }
func TestFenceWaitsForDeliveryWithoutBlockingAnotherPartition(t *testing.T) {
	f := openTest(t, t.TempDir())
	ctx := context.Background()
	a := Route{"a", "box-a", 1}
	b := Route{"b", "box-a", 1}
	for _, r := range []Route{a, b} {
		if err := f.Activate(ctx, r, clean); err != nil {
			t.Fatal(err)
		}
	}
	entered, release, used := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	releaseDelivery := sync.OnceFunc(func() { close(release) })
	t.Cleanup(releaseDelivery)
	go func() { used <- f.Use(ctx, a, func(context.Context) error { close(entered); <-release; return nil }) }()
	<-entered
	fenced := make(chan error, 1)
	var discarded atomic.Bool
	go func() { fenced <- f.Fence(ctx, a, func(context.Context) error { discarded.Store(true); return nil }) }()
	other := make(chan error, 1)
	go func() { other <- f.Use(ctx, b, clean) }()
	select {
	case err := <-other:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("unrelated partition blocked")
	}
	select {
	case err := <-fenced:
		t.Fatal("fence acknowledged before delivery finished", err)
	case <-time.After(30 * time.Millisecond):
	}
	if discarded.Load() {
		t.Fatal("cleanup ran before admitted delivery finished")
	}
	releaseDelivery()
	if err := <-used; err != nil {
		t.Fatal(err)
	}
	if err := <-fenced; err != nil {
		t.Fatal(err)
	}
	if !discarded.Load() {
		t.Fatal("fence missed call cleanup")
	}
	if err := f.Use(ctx, a, func(context.Context) error { t.Error("late delivery"); return nil }); !errors.Is(err, ErrFenced) {
		t.Fatal(err)
	}
}
func TestRestartAndFailedCleanupCannotResurrectEpoch(t *testing.T) {
	dir := t.TempDir()
	f := openTest(t, dir)
	ctx := context.Background()
	r := Route{"a", "box-a", 7}
	if err := f.Activate(ctx, r, clean); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir, 8, 2); err == nil {
		t.Fatal("two live writers")
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	f = openTest(t, dir)
	if err := f.Use(ctx, r, clean); !errors.Is(err, ErrFenced) {
		t.Fatal("restart resurrected route", err)
	}
	if err := f.Activate(ctx, r, clean); !errors.Is(err, ErrFenced) {
		t.Fatal("reused epoch", err)
	}
	r.Epoch++
	failure := errors.New("cleanup failed")
	if err := f.Activate(ctx, r, func(context.Context) error { return failure }); !errors.Is(err, failure) {
		t.Fatal(err)
	}
	if err := f.Use(ctx, r, clean); !errors.Is(err, ErrFenced) {
		t.Fatal("failed cleanup enabled delivery", err)
	}
	f.Close()
	f = openTest(t, dir)
	if err := f.Activate(ctx, r, clean); !errors.Is(err, ErrFenced) {
		t.Fatal("failed epoch was not durable", err)
	}
	r.Epoch++
	if err := f.Activate(ctx, r, clean); err != nil {
		t.Fatal(err)
	}
	if err := f.Use(ctx, r, clean); err != nil {
		t.Fatal(err)
	}
}
func TestBoundedDeliveryAndCanceledActivation(t *testing.T) {
	f := openTest(t, t.TempDir())
	r := Route{"a", "box-a", 1}
	ctx := context.Background()
	if err := f.Activate(ctx, r, clean); err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{}, 2)
	release := make(chan struct{})
	releaseDelivery := sync.OnceFunc(func() { close(release) })
	t.Cleanup(releaseDelivery)
	done := make(chan error, 2)
	for range 2 {
		go func() {
			done <- f.Use(ctx, r, func(context.Context) error { entered <- struct{}{}; <-release; return nil })
		}()
	}
	<-entered
	<-entered
	if err := f.Use(ctx, r, clean); !errors.Is(err, ErrCapacity) {
		t.Fatal("unbounded pending queue", err)
	}
	releaseDelivery()
	<-done
	<-done
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	r.Epoch++
	if err := f.Activate(canceled, r, clean); err == nil {
		t.Fatal("activated canceled change")
	}
	if err := f.Use(ctx, r, clean); !errors.Is(err, ErrFenced) {
		t.Fatal(err)
	}
}
