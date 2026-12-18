// Package events defines signed, ephemeral, bounded codifiable event envelopes
// using the frozen nexum/event/v1 wire schema.
//
// Events in Comlink are strictly RAM-only metadata. Callers must never place
// plaintext speech, ciphertext, raw call IDs, or speech keys into event fields.
package events

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"strings"
	"unicode/utf8"

	"github.com/WillBeebe/nexum/v3/nex"
)

const (
	Schema           = "nexum/event/v1"
	Domain           = "nexum/codifiable-event/v1"
	WirePrefix       = "comlink/fari-event/v1\n"
	GenesisPrev      = "genesis"
	MaxAttrs         = 16
	MaxMetrics       = 16
	MaxTokenLen      = 96
	MaxValueLen      = 256
	MaxEnvelopeBytes = 16384

	FariTextBase uint16 = 0xfd00
)

const fariTextMax uint16 = FariTextBase + 0xff

var valueReplacer = strings.NewReplacer("\r\n", " ", "\r", " ", "\n", " ", "\x00", "")

// Record is the signed payload of a codifiable event envelope.
// Field order, names, types, and JSON tags are frozen to match nexum/v3/event
// and nectere/internal/codevents byte-for-byte.
type Record struct {
	Attrs            map[string]string `json:"attrs,omitempty"`
	Metrics          map[string]int64  `json:"metrics,omitempty"`
	Component        string            `json:"component"`
	Kind             string            `json:"kind"`
	Action           string            `json:"action"`
	Outcome          string            `json:"outcome,omitempty"`
	CodifyTarget     string            `json:"codify_target,omitempty"`
	SubjectDigest    string            `json:"subject_digest,omitempty"`
	PolicyDigest     string            `json:"policy_digest,omitempty"`
	PrevDigest       string            `json:"prev_digest,omitempty"`
	Origin           string            `json:"origin,omitempty"`
	Seq              uint64            `json:"seq,omitempty"`
	ObservedAtUnixMs int64             `json:"observed_at_unix_ms"`
	Count            int64             `json:"count,omitempty"`
}

// Envelope wraps a Record with its schema, signing author, and Ed25519
// signature produced under Domain.
type Envelope struct {
	Schema    string     `json:"schema"`
	Author    nex.Public `json:"author"`
	Record    Record     `json:"record"`
	Signature []byte     `json:"signature"`
}

// Observer receives ephemeral, sanitized codifiable event records.
// Implementations must be nonblocking, thread-safe, and must not persist speech.
type Observer interface {
	ObserveEvent(Record)
}

// ObserverFunc adapts a function to the Observer interface.
type ObserverFunc func(Record)

// ObserveEvent invokes f with r when f is non-nil.
func (f ObserverFunc) ObserveEvent(r Record) {
	if f != nil {
		f(r)
	}
}

// Validate enforces syntax, digest, count, and size bounds on r.
func (r Record) Validate() error {
	if !isValidToken(r.Component) {
		return errors.New("events: invalid component")
	}
	if !isValidToken(r.Kind) {
		return errors.New("events: invalid kind")
	}
	if !isValidToken(r.Action) {
		return errors.New("events: invalid action")
	}
	if r.Outcome != "" && !isValidToken(r.Outcome) {
		return errors.New("events: invalid outcome")
	}
	if r.CodifyTarget != "" && !isValidToken(r.CodifyTarget) {
		return errors.New("events: invalid codify_target")
	}
	if r.Origin != "" && !isValidToken(r.Origin) {
		return errors.New("events: invalid origin")
	}
	if r.SubjectDigest != "" && !isLowerHex64(r.SubjectDigest) {
		return errors.New("events: invalid subject_digest")
	}
	if r.PolicyDigest != "" && !isLowerHex64(r.PolicyDigest) {
		return errors.New("events: invalid policy_digest")
	}
	if r.PrevDigest != "" && r.PrevDigest != GenesisPrev && !isLowerHex64(r.PrevDigest) {
		return errors.New("events: invalid prev_digest")
	}
	if len(r.Attrs) > MaxAttrs {
		return fmt.Errorf("events: attrs count %d exceeds %d", len(r.Attrs), MaxAttrs)
	}
	for k, v := range r.Attrs {
		if !isValidToken(k) {
			return fmt.Errorf("events: invalid attr key %q", k)
		}
		if !isValidValue(v) {
			return fmt.Errorf("events: invalid attr value for key %q", k)
		}
	}
	if len(r.Metrics) > MaxMetrics {
		return fmt.Errorf("events: metrics count %d exceeds %d", len(r.Metrics), MaxMetrics)
	}
	for k := range r.Metrics {
		if !isValidToken(k) {
			return fmt.Errorf("events: invalid metric key %q", k)
		}
	}
	if r.ObservedAtUnixMs < 0 {
		return errors.New("events: observed_at_unix_ms must be non-negative")
	}
	if r.Count < 0 {
		return errors.New("events: count must be non-negative")
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return fmt.Errorf("events: marshal record: %w", err)
	}
	if len(raw) > MaxEnvelopeBytes {
		return fmt.Errorf("events: marshaled record %d bytes exceeds %d", len(raw), MaxEnvelopeBytes)
	}
	return nil
}

// Sign validates r, signs it with id under Domain, and verifies the resulting
// marshaled envelope stays within MaxEnvelopeBytes.
func Sign(id nex.Identity, r Record) (Envelope, error) {
	if err := r.Validate(); err != nil {
		return Envelope{}, err
	}
	pub, err := id.Public()
	if err != nil {
		return Envelope{}, fmt.Errorf("events: invalid identity: %w", err)
	}
	if err := pub.Validate(); err != nil {
		return Envelope{}, fmt.Errorf("events: invalid author public key: %w", err)
	}
	cloned := cloneRecord(r)
	if _, err := nex.TryHash(cloned); err != nil {
		return Envelope{}, fmt.Errorf("events: hash record: %w", err)
	}
	env := Envelope{
		Schema:    Schema,
		Author:    pub,
		Record:    cloned,
		Signature: nex.Sign(id, Domain, cloned),
	}
	raw, err := json.Marshal(env)
	if err != nil {
		return Envelope{}, fmt.Errorf("events: marshal envelope: %w", err)
	}
	if len(raw) > MaxEnvelopeBytes {
		return Envelope{}, fmt.Errorf("events: marshaled envelope %d bytes exceeds %d", len(raw), MaxEnvelopeBytes)
	}
	return env, nil
}

// Verify checks e's schema, record bounds, author key validity, serialized size,
// and Ed25519 signature under Domain.
func (e Envelope) Verify() error {
	if e.Schema != Schema {
		return fmt.Errorf("events: unsupported schema %q", e.Schema)
	}
	if err := e.Record.Validate(); err != nil {
		return err
	}
	if err := e.Author.Validate(); err != nil {
		return fmt.Errorf("events: invalid author: %w", err)
	}
	if len(e.Signature) != ed25519.SignatureSize {
		return errors.New("events: invalid signature length")
	}
	raw, err := json.Marshal(e)
	if err != nil {
		return fmt.Errorf("events: marshal envelope: %w", err)
	}
	if len(raw) > MaxEnvelopeBytes {
		return fmt.Errorf("events: marshaled envelope %d bytes exceeds %d", len(raw), MaxEnvelopeBytes)
	}
	if err := nex.Verify(e.Author, Domain, e.Record, e.Signature); err != nil {
		return fmt.Errorf("events: %w", err)
	}
	return nil
}

// Digest returns the lowercase hex SHA-256 digest of the canonical JSON
// encoding of e using nex.TryHash.
func (e Envelope) Digest() (string, error) {
	return nex.TryHash(e)
}

// SanitizeToken normalizes raw into a lowercase ASCII token matching
// ^[a-z0-9][a-z0-9_.:/-]{0,95}$. It returns "" if no leading ASCII
// alphanumeric character remains.
func SanitizeToken(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(min(len(s), MaxTokenLen))
	prevUnderscore := false
	for _, r := range s {
		isAlnum := (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')
		if b.Len() == 0 {
			if !isAlnum {
				continue
			}
			b.WriteByte(byte(r))
			prevUnderscore = false
			continue
		}
		if b.Len() >= MaxTokenLen {
			break
		}
		if isAlnum || r == '.' || r == ':' || r == '/' || r == '-' {
			b.WriteByte(byte(r))
			prevUnderscore = false
			continue
		}
		if !prevUnderscore {
			b.WriteByte('_')
			prevUnderscore = true
		}
	}
	return strings.TrimRight(b.String(), "_")
}

// SanitizeValue normalizes raw into a valid attribute value: valid UTF-8,
// without NUL, CR, or LF bytes, truncated to at most MaxValueLen bytes on a
// UTF-8 rune boundary.
func SanitizeValue(raw string) string {
	s := strings.ToValidUTF8(raw, "")
	s = valueReplacer.Replace(s)
	if len(s) <= MaxValueLen {
		return s
	}
	cut := 0
	for i := range s {
		if i > MaxValueLen {
			break
		}
		cut = i
	}
	return s[:cut]
}

// MarshalWire verifies env and encodes it as WirePrefix followed by compact JSON,
// rejecting payloads exceeding len(WirePrefix)+MaxEnvelopeBytes.
func MarshalWire(env Envelope) ([]byte, error) {
	if err := env.Verify(); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(env)
	if err != nil {
		return nil, fmt.Errorf("events: marshal envelope: %w", err)
	}
	if len(raw) > MaxEnvelopeBytes {
		return nil, fmt.Errorf("events: marshaled envelope %d bytes exceeds %d", len(raw), MaxEnvelopeBytes)
	}
	out := make([]byte, 0, len(WirePrefix)+len(raw))
	out = append(out, WirePrefix...)
	out = append(out, raw...)
	if len(out) > len(WirePrefix)+MaxEnvelopeBytes {
		return nil, fmt.Errorf("events: wire payload %d bytes exceeds %d", len(out), len(WirePrefix)+MaxEnvelopeBytes)
	}
	return out, nil
}

// UnmarshalWire checks WirePrefix, enforces the wire size cap, strictly decodes
// a single JSON Envelope with no unknown fields, and verifies its signature.
func UnmarshalWire(payload []byte) (Envelope, error) {
	if !bytes.HasPrefix(payload, []byte(WirePrefix)) {
		return Envelope{}, errors.New("events: missing wire prefix")
	}
	if len(payload) > len(WirePrefix)+MaxEnvelopeBytes {
		return Envelope{}, fmt.Errorf("events: wire payload %d bytes exceeds %d", len(payload), len(WirePrefix)+MaxEnvelopeBytes)
	}
	return unmarshalStrictEnvelope(payload[len(WirePrefix):])
}

// EncodeFariTextTokens verifies env and encodes its compact JSON bytes as
// FariTextBase + uint16(b).
func EncodeFariTextTokens(env Envelope) ([]uint16, error) {
	if err := env.Verify(); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(env)
	if err != nil {
		return nil, fmt.Errorf("events: marshal envelope: %w", err)
	}
	if len(raw) > MaxEnvelopeBytes {
		return nil, fmt.Errorf("events: marshaled envelope %d bytes exceeds %d", len(raw), MaxEnvelopeBytes)
	}
	tokens := make([]uint16, len(raw))
	for i, b := range raw {
		tokens[i] = FariTextBase + uint16(b)
	}
	return tokens, nil
}

// DecodeFariTextTokens decodes tokens in the range 0xfd00..0xfdff back into
// compact JSON, strictly unmarshals a single Envelope, and verifies it.
func DecodeFariTextTokens(tokens []uint16) (Envelope, error) {
	if len(tokens) == 0 {
		return Envelope{}, errors.New("events: empty fari text token stream")
	}
	if len(tokens) > MaxEnvelopeBytes {
		return Envelope{}, fmt.Errorf("events: fari text token stream %d exceeds %d", len(tokens), MaxEnvelopeBytes)
	}
	raw := make([]byte, len(tokens))
	for i, tok := range tokens {
		if tok < FariTextBase || tok > fariTextMax {
			return Envelope{}, fmt.Errorf("events: fari text token 0x%04x at index %d out of range", tok, i)
		}
		raw[i] = byte(tok - FariTextBase)
	}
	return unmarshalStrictEnvelope(raw)
}

func unmarshalStrictEnvelope(body []byte) (Envelope, error) {
	if len(body) == 0 {
		return Envelope{}, errors.New("events: empty envelope payload")
	}
	if len(body) > MaxEnvelopeBytes {
		return Envelope{}, fmt.Errorf("events: envelope payload %d bytes exceeds %d", len(body), MaxEnvelopeBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	var env Envelope
	if err := dec.Decode(&env); err != nil {
		return Envelope{}, fmt.Errorf("events: decode envelope: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return Envelope{}, errors.New("events: trailing data after envelope")
	}
	if err := env.Verify(); err != nil {
		return Envelope{}, err
	}
	return env, nil
}

func cloneRecord(r Record) Record {
	if len(r.Attrs) == 0 {
		r.Attrs = nil
	} else {
		r.Attrs = maps.Clone(r.Attrs)
	}
	if len(r.Metrics) == 0 {
		r.Metrics = nil
	} else {
		r.Metrics = maps.Clone(r.Metrics)
	}
	return r
}

func isValidToken(s string) bool {
	if len(s) == 0 || len(s) > MaxTokenLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlnum := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if i == 0 {
			if !isAlnum {
				return false
			}
			continue
		}
		if !isAlnum && c != '_' && c != '.' && c != ':' && c != '/' && c != '-' {
			return false
		}
	}
	return true
}

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < 64; i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func isValidValue(s string) bool {
	if len(s) > MaxValueLen || !utf8.ValidString(s) {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] == 0 || s[i] == '\r' || s[i] == '\n' {
			return false
		}
	}
	return true
}
