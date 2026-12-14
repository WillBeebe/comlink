package ownership

import (
	"context"
	"encoding/json"
	"net/http"
)

// EventFences is the last receiving barrier at a persistent home gateway. It
// stores only sealed ownership epochs, never events or call state. A worker HTTP
// timeout is not proof that a remote logging callback has finished; the
// coordinator seals this barrier before it can acknowledge an owner handoff.
type EventFences struct{ store *Fences }

func OpenEventFences(dir string, maxPartitions int) (*EventFences, error) {
	f, err := Open(dir, maxPartitions, 1)
	if err != nil {
		return nil, err
	}
	return &EventFences{f}, nil
}
func (e *EventFences) Close() error { return e.store.Close() }
func (e *EventFences) Seal(ctx context.Context, r Route) error {
	return e.store.Seal(ctx, r, func(context.Context) error { return nil })
}
func (e *EventFences) Use(ctx context.Context, r Route, deliver func(context.Context) error) error {
	if !r.valid() || deliver == nil {
		return ErrFenced
	}
	f := e.store
	f.lifecycle.RLock()
	defer f.lifecycle.RUnlock()
	if f.closed {
		return ErrFenced
	}
	p, err := f.get(r.Partition, true)
	if err != nil {
		return err
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	if r.Epoch <= p.route.Epoch {
		return ErrFenced
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	return deliver(ctx)
}
func (e *EventFences) Handler(coordinator [32]byte) http.Handler {
	return PrivateHandler("/owner/event-fence", map[[32]byte]string{coordinator: "coordinator"}, func(ctx context.Context, _ string, raw json.RawMessage) (any, error) {
		var route Route
		if json.Unmarshal(raw, &route) != nil {
			return nil, ErrFenced
		}
		return nil, e.Seal(ctx, route)
	})
}
func (s *Sender) FenceEvents(ctx context.Context, r Route) error {
	return s.post(ctx, "/owner/event-fence", r)
}

type EventSealer interface {
	FenceEvents(context.Context, Route) error
}

// DeliveryControl extends the worker fence through every receiving home. An
// unreachable home withholds handoff acknowledgement, never silently skips it.
type DeliveryControl struct {
	WorkerControl
	Homes []EventSealer
}

func (c DeliveryControl) Seal(ctx context.Context, r Route) error {
	if c.WorkerControl == nil || len(c.Homes) == 0 {
		return ErrFenced
	}
	if err := c.WorkerControl.Seal(ctx, r); err != nil {
		return err
	}
	for _, home := range c.Homes {
		if home == nil {
			return ErrFenced
		}
		if err := home.FenceEvents(ctx, r); err != nil {
			return err
		}
	}
	return nil
}
