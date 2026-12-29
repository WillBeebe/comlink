package endpoint

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"

	"github.com/WillBeebe/comlink/events"
	"github.com/WillBeebe/nexum/v3/nex"
)

// SetCodifiableObserver registers an ephemeral, RAM-only observer for sanitized
// handset lifecycle and data-drop event records. Passing nil clears the observer.
// The callback is always invoked outside Phone's internal mutex and never
// receives plaintext speech, ciphertext, raw call IDs, or speech keys.
func (p *Phone) SetCodifiableObserver(fn func(events.Record)) {
	if p == nil {
		return
	}
	if fn == nil {
		p.codifiableObserver.Store(nil)
		return
	}
	p.codifiableObserver.Store(&fn)
}

func (p *Phone) emitCodifiable(r events.Record) {
	if p == nil {
		return
	}
	ptr := p.codifiableObserver.Load()
	if ptr == nil || *ptr == nil {
		return
	}
	if r.Component == "" {
		r.Component = "comlink"
	}
	if r.CodifyTarget == "" {
		r.CodifyTarget = "protocol_policy"
	}
	if r.ObservedAtUnixMs == 0 {
		r.ObservedAtUnixMs = time.Now().UnixMilli()
	}
	if r.Validate() != nil {
		return
	}
	(*ptr)(r)
}

func (p *Phone) dispatchEvent(ev Event) {
	if p.notify != nil {
		p.notify(ev)
	}
	p.emitLifecycleEvent(ev)
}

func (p *Phone) emitLifecycleEvent(ev Event) {
	if p == nil || p.codifiableObserver.Load() == nil {
		return
	}
	kind := "data"
	action := ""
	switch ev.Type {
	case "ring", "answer", "reject", "hangup", "closed", "disconnected":
		kind = "lifecycle"
		action = ev.Type
	default:
		action = events.SanitizeToken(ev.Type)
		if action == "" {
			action = "event"
		}
	}
	p.emitCodifiable(events.Record{
		Component:        "comlink",
		Kind:             kind,
		Action:           action,
		CodifyTarget:     "protocol_policy",
		SubjectDigest:    callSubjectDigest(ev.Call),
		ObservedAtUnixMs: time.Now().UnixMilli(),
	})
}

func (p *Phone) emitDataDropped(call, reason string) {
	if p == nil || p.codifiableObserver.Load() == nil {
		return
	}
	var attrs map[string]string
	if clean := events.SanitizeToken(reason); clean != "" {
		attrs = map[string]string{"reason": clean}
	}
	p.emitCodifiable(events.Record{
		Component:        "comlink",
		Kind:             "data",
		Action:           "data_dropped",
		Outcome:          "dropped",
		CodifyTarget:     "protocol_policy",
		SubjectDigest:    callSubjectDigest(call),
		Attrs:            attrs,
		ObservedAtUnixMs: time.Now().UnixMilli(),
	})
}

func callSubjectDigest(call string) string {
	if call == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(call))
	return hex.EncodeToString(sum[:])
}

// SendCodifiableEvent signs rec with id, encodes it with events.MarshalWire,
// sends it over an answered call via SendData, and clears the wire buffer.
func (p *Phone) SendCodifiableEvent(ctx context.Context, call string, id nex.Identity, rec events.Record) (events.Envelope, error) {
	if p == nil {
		return events.Envelope{}, errors.New("handset: nil phone")
	}
	env, err := events.Sign(id, rec)
	if err != nil {
		return events.Envelope{}, err
	}
	wire, err := events.MarshalWire(env)
	if err != nil {
		return events.Envelope{}, err
	}
	defer clear(wire)
	if _, err := p.SendData(ctx, call, wire); err != nil {
		return events.Envelope{}, err
	}
	return env, nil
}

// HandleCodifiableEvents installs a HandleData handler for events.WirePrefix
// that decodes and verifies each signed envelope, confirms env.Author matches
// the authenticated circuit peer sender, and invokes fn. Passing nil removes
// the handler. Invalid, tampered, or author-spoofed payloads are dropped.
func (p *Phone) HandleCodifiableEvents(fn func(call string, sender nex.Public, env events.Envelope)) {
	if p == nil {
		return
	}
	if fn == nil {
		p.HandleData(events.WirePrefix, nil)
		return
	}
	p.HandleData(events.WirePrefix, func(call string, sender nex.Public, payload []byte) (string, error) {
		env, err := events.UnmarshalWire(payload)
		if err != nil {
			return "", err
		}
		if env.Author.ID() != sender.ID() {
			return "", errors.New("handset: codifiable event author mismatch")
		}
		fn(call, sender, env)
		return "", nil
	})
}
