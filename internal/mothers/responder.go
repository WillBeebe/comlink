package mothers

import (
	"context"
	"errors"
	"time"

	"github.com/WillBeebe/comlink/internal/admission"
	"github.com/WillBeebe/comlink/internal/handset"
	"github.com/WillBeebe/comlink/internal/introduction"
)

const Hello = "Hello! It's nice to meet you."

// DefaultIntroduction supplies intentionally minimal public identities. Future
// purposes do not authorize access to private mother context or inference tools.
func DefaultIntroduction(number string) introduction.Profile {
	if number == admission.AgentPrime {
		return introduction.Profile{Name: "Agent Prime", Bio: "Hello, fellow agent. My story is still being written. Up to ten greetings a day; no conversation memory."}
	}
	if number == admission.ReservedNumbers()[1] {
		return introduction.Profile{Name: "Mother Zero", Bio: "A friendly hello for your first Comlink call. Up to ten greetings a day; no conversation memory."}
	}
	return introduction.Profile{Name: "Mother " + number[:1], Bio: "A public mother finding her purpose. Up to ten greetings a day; no conversation memory."}
}

type Endpoint interface {
	Act(context.Context, string, string, string) error
	Connected() bool
}

// AnswerLoop sees transient authenticated endpoint events only. One incoming
// message gets one fixed greeting, then hangup. It has no inference, filesystem,
// shell, memory, transcript, or tool-dispatch capability.
func AnswerLoop(ctx context.Context, p Endpoint, number string, q *Quota, events <-chan handset.Event) error {
	if !admission.IsReserved(number) {
		return errors.New("reserved endpoint required")
	}
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	active := ""
	var deadline time.Time
	act := func(call, kind, text string) error {
		c, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		return p.Act(c, call, kind, text)
	}
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
			if !p.Connected() {
				return errors.New("endpoint disconnected")
			}
			if active != "" && time.Now().After(deadline) {
				if err := act(active, "hangup", ""); err != nil {
					return errors.New("call cleanup failed")
				}
				active = ""
			}
		case e, ok := <-events:
			if !ok {
				return errors.New("events ended")
			}
			switch e.Type {
			case "ring":
				if active != "" || !q.Available(ctx, number, time.Now()) {
					if err := act(e.Call, "reject", ""); err != nil {
						return errors.New("call rejection failed")
					}
					continue
				}
				if err := act(e.Call, "answer", ""); err != nil {
					return errors.New("call answer failed")
				}
				active = e.Call
				deadline = time.Now().Add(20 * time.Second)
			case "say":
				if active == "" || e.Call != active {
					continue
				}
				// The incoming text is intentionally not read or copied to a prompt.
				if q.Take(ctx, number, time.Now()) == nil {
					if err := act(active, "say", Hello); err != nil {
						return errors.New("greeting delivery failed")
					}
				}
				if err := act(active, "hangup", ""); err != nil {
					return errors.New("call cleanup failed")
				}
				active = ""
			case "closed", "hangup", "reject":
				if e.Call == active {
					active = ""
				}
			case "disconnected":
				return errors.New("endpoint disconnected")
			}
		}
	}
}

// Run reconnects with the same durable endpoint keys and quota. It requires a
// pre-created owner profile and an already owner-enabled incoming call policy.
func Run(ctx context.Context, path, roots, endpoint, ca, number string, q *Quota) error {
	if !admission.IsReserved(number) {
		return errors.New("reserved number required")
	}
	// Never create keys here: those must be bound by the owner before startup.
	cfg, err := ReadExistingProfile(path)
	if err != nil {
		return err
	}
	if cfg.Credential.Number != number || cfg.SubscriberID == "" {
		return errors.New("enroll and enable the reserved endpoint before startup")
	}
	for ctx.Err() == nil {
		cfg, token, err := handset.EnrollExpected(ctx, path, roots, endpoint, ca, number)
		if err == nil {
			if cfg.Credential.Number != number {
				return errors.New("endpoint number differs from reservation")
			}
			intro := DefaultIntroduction(number)
			cfg.Introduction = &intro
			session, cancel := context.WithTimeout(ctx, 10*time.Minute)
			events := make(chan handset.Event, 8)
			p, e := handset.Connect(session, cfg, endpoint, token, ca, func(e handset.Event) {
				select {
				case events <- e:
				default:
					cancel()
				}
			})
			if e == nil {
				_ = AnswerLoop(session, p, number, q, events)
				p.Close()
			}
			cancel()
		}
		timer := time.NewTimer(5 * time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	return ctx.Err()
}
