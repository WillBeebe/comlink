// Package actioncard defines compact, bounded, owner-signed human-decision
// cards carried over encrypted Comlink circuits.
package actioncard

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/WillBeebe/nexum/v3/circuit"
)

const (
	ActionCardVersion         = 1
	ActionCardSchema          = "comlink.action_card/v1"
	ActionCardReplySchema     = "comlink.action_card_reply/v1"
	ActionCardWirePrefix      = "comlink-action-card-v1\n"
	ActionCardReplyWirePrefix = "comlink-action-card-reply-v1\n"
	ActionCardReplySignDomain = "comlink/action-card-reply/v1"
	MaxActionCardBytes        = 3500
	MaxActionCardReplyBytes   = 3500
	MaxActionCardOptions      = 8
)

// ActionOption describes one structured decision action presented on a mobile ActionCard.
type ActionOption struct {
	ID           string `json:"id"`
	Label        string `json:"label"`
	Style        string `json:"style,omitempty"`
	RequiresText bool   `json:"requires_text,omitempty"`
}

func (o ActionOption) Validate() error {
	if !validSafeToken(o.ID, 64, false) {
		return errors.New("action_card: invalid option id")
	}
	if !validSafeLine(o.Label, 80, false) {
		return errors.New("action_card: invalid option label")
	}
	switch o.Style {
	case "", "default", "primary", "destructive":
	default:
		return errors.New("action_card: invalid option style")
	}
	return nil
}

// ActionCard is a compact (<= 3500 B JSON) mobile human-decision card delivered
// over an authenticated, encrypted Comlink circuit (under the 4096 B iOS ceiling).
type ActionCard struct {
	Schema    string         `json:"schema"`
	ID        string         `json:"id"`
	Kind      string         `json:"kind"`
	SwarmID   string         `json:"swarm_id,omitempty"`
	TaskName  string         `json:"task_name,omitempty"`
	GateID    string         `json:"gate_id,omitempty"`
	Title     string         `json:"title"`
	Summary   string         `json:"summary"`
	Actions   []ActionOption `json:"actions"`
	ExpiresAt time.Time      `json:"expires_at,omitempty"`
	Nonce     string         `json:"nonce"`
}

// Validate checks field bounds, safe UTF-8 characters, unique action options,
// and the <= 3500-byte marshaled JSON ceiling.
func (c ActionCard) Validate() error {
	if c.Schema != ActionCardSchema {
		return errors.New("action_card: unexpected schema")
	}
	if !validSafeToken(c.ID, 128, false) {
		return errors.New("action_card: invalid id")
	}
	if !validSafeToken(c.Kind, 64, false) {
		return errors.New("action_card: invalid kind")
	}
	if !validSafeToken(c.SwarmID, 128, true) || !validSafeToken(c.TaskName, 128, true) || !validSafeToken(c.GateID, 128, true) {
		return errors.New("action_card: invalid swarm/task/gate identifier")
	}
	if !validSafeLine(c.Title, 160, false) {
		return errors.New("action_card: invalid title")
	}
	if !validSafeText(c.Summary, 2000, true) {
		return errors.New("action_card: invalid summary")
	}
	if !validSafeToken(c.Nonce, 128, false) {
		return errors.New("action_card: invalid nonce")
	}
	if len(c.Actions) == 0 || len(c.Actions) > MaxActionCardOptions {
		return fmt.Errorf("action_card: expected 1..%d action options", MaxActionCardOptions)
	}
	seen := make(map[string]struct{}, len(c.Actions))
	for _, opt := range c.Actions {
		if err := opt.Validate(); err != nil {
			return err
		}
		if _, dup := seen[opt.ID]; dup {
			return errors.New("action_card: duplicate action option id")
		}
		seen[opt.ID] = struct{}{}
	}
	_, err := c.MarshalJSONBounded()
	return err
}

// MarshalJSONBounded normalizes Schema and ExpiresAt UTC, validates the card,
// and returns compact marshaled JSON guaranteed <= MaxActionCardBytes (3500 B).
func (c ActionCard) MarshalJSONBounded() ([]byte, error) {
	if c.Schema == "" {
		c.Schema = ActionCardSchema
	}
	if !c.ExpiresAt.IsZero() {
		c.ExpiresAt = c.ExpiresAt.UTC()
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxActionCardBytes {
		return nil, fmt.Errorf("action_card: payload %d bytes exceeds %d byte cap", len(raw), MaxActionCardBytes)
	}
	return raw, nil
}

// MarshalWire validates and encodes the ActionCard into compact JSON <= 3500 B.
func (c ActionCard) MarshalWire() (string, error) {
	if c.Schema == "" {
		c.Schema = ActionCardSchema
	}
	if err := c.Validate(); err != nil {
		return "", err
	}
	raw, err := c.MarshalJSONBounded()
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

// ParseActionCard parses and validates a marshaled ActionCard JSON payload.
func ParseActionCard(raw []byte) (ActionCard, error) {
	if len(raw) == 0 || len(raw) > MaxActionCardBytes {
		return ActionCard{}, fmt.Errorf("action_card: invalid payload size %d", len(raw))
	}
	var card ActionCard
	if err := json.Unmarshal(raw, &card); err != nil {
		return ActionCard{}, err
	}
	if err := card.Validate(); err != nil {
		return ActionCard{}, err
	}
	return card, nil
}

// ParseActionCardWire detects and validates an ActionCard carried in circuit say
// text (supporting either ActionCardWirePrefix + JSON or raw Schema-tagged JSON).
func ParseActionCardWire(text string) (card ActionCard, isCard bool, err error) {
	if strings.HasPrefix(text, ActionCardWirePrefix) {
		body := strings.TrimPrefix(text, ActionCardWirePrefix)
		card, err = ParseActionCard([]byte(body))
		return card, true, err
	}
	trimmed := strings.TrimSpace(text)
	if !strings.HasPrefix(trimmed, "{") {
		return ActionCard{}, false, nil
	}
	var probe struct {
		Schema string `json:"schema"`
	}
	if json.Unmarshal([]byte(trimmed), &probe) != nil || probe.Schema != ActionCardSchema {
		return ActionCard{}, false, nil
	}
	card, err = ParseActionCard([]byte(trimmed))
	return card, true, err
}

// ActionCardReply is the owner-signed mobile response sent via Agree().
type ActionCardReply struct {
	Schema       string    `json:"schema"`
	CardID       string    `json:"card_id"`
	ActionID     string    `json:"action_id"`
	Text         string    `json:"text,omitempty"`
	Nonce        string    `json:"nonce"`
	SwarmID      string    `json:"swarm_id,omitempty"`
	TaskName     string    `json:"task_name,omitempty"`
	GateID       string    `json:"gate_id,omitempty"`
	CallID       string    `json:"call_id,omitempty"`
	SignerNumber string    `json:"signer_number,omitempty"`
	OwnerPubKey  []byte    `json:"owner_pub_key"`
	SignedAt     time.Time `json:"signed_at"`
	Signature    []byte    `json:"signature"`
}

type actionCardReplySigningPayload struct {
	Schema       string    `json:"schema"`
	CardID       string    `json:"card_id"`
	ActionID     string    `json:"action_id"`
	Text         string    `json:"text,omitempty"`
	Nonce        string    `json:"nonce"`
	SwarmID      string    `json:"swarm_id,omitempty"`
	TaskName     string    `json:"task_name,omitempty"`
	GateID       string    `json:"gate_id,omitempty"`
	CallID       string    `json:"call_id,omitempty"`
	SignerNumber string    `json:"signer_number,omitempty"`
	OwnerPubKey  []byte    `json:"owner_pub_key"`
	SignedAt     time.Time `json:"signed_at"`
}

func (r ActionCardReply) validateFields() error {
	if r.Schema != ActionCardReplySchema {
		return errors.New("action_card_reply: unexpected schema")
	}
	if !validSafeToken(r.CardID, 128, false) {
		return errors.New("action_card_reply: invalid card_id")
	}
	if !validSafeToken(r.ActionID, 64, false) {
		return errors.New("action_card_reply: invalid action_id")
	}
	if !validSafeText(r.Text, 2000, true) {
		return errors.New("action_card_reply: invalid text")
	}
	if !validSafeToken(r.Nonce, 128, false) {
		return errors.New("action_card_reply: invalid nonce")
	}
	if !validSafeToken(r.SwarmID, 128, true) || !validSafeToken(r.TaskName, 128, true) || !validSafeToken(r.GateID, 128, true) || !validSafeToken(r.CallID, 128, true) || !validSafeToken(r.SignerNumber, 128, true) {
		return errors.New("action_card_reply: invalid metadata field")
	}
	if r.SignedAt.IsZero() {
		return errors.New("action_card_reply: signed_at required")
	}
	if len(r.OwnerPubKey) != ed25519.PublicKeySize {
		return errors.New("action_card_reply: invalid owner public key")
	}
	return nil
}

func (r ActionCardReply) signingBytes() []byte {
	payload := actionCardReplySigningPayload{
		Schema:       r.Schema,
		CardID:       r.CardID,
		ActionID:     r.ActionID,
		Text:         r.Text,
		Nonce:        r.Nonce,
		SwarmID:      r.SwarmID,
		TaskName:     r.TaskName,
		GateID:       r.GateID,
		CallID:       r.CallID,
		SignerNumber: r.SignerNumber,
		OwnerPubKey:  r.OwnerPubKey,
		SignedAt:     r.SignedAt.UTC(),
	}
	raw, _ := json.Marshal(payload)
	out := make([]byte, 0, len(ActionCardReplySignDomain)+1+len(raw))
	out = append(out, ActionCardReplySignDomain...)
	out = append(out, 0)
	out = append(out, raw...)
	return out
}

// MarshalJSONBounded serializes the ActionCardReply and enforces <= MaxActionCardReplyBytes.
func (r ActionCardReply) MarshalJSONBounded() ([]byte, error) {
	if !r.SignedAt.IsZero() {
		r.SignedAt = r.SignedAt.UTC()
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxActionCardReplyBytes {
		return nil, fmt.Errorf("action_card_reply: payload %d bytes exceeds %d byte cap", len(raw), MaxActionCardReplyBytes)
	}
	return raw, nil
}

// SignActionCardReply binds owner's Ed25519 public key and signs the canonical
// domain-separated ActionCardReply payload.
func SignActionCardReply(owner circuit.Identity, reply ActionCardReply) (ActionCardReply, error) {
	pub, err := owner.Public()
	if err != nil {
		return ActionCardReply{}, err
	}
	if len(owner.Signing) != ed25519.PrivateKeySize {
		return ActionCardReply{}, errors.New("action_card_reply: invalid signing key")
	}
	if reply.Schema == "" {
		reply.Schema = ActionCardReplySchema
	}
	if reply.SignedAt.IsZero() {
		reply.SignedAt = time.Now().UTC()
	} else {
		reply.SignedAt = reply.SignedAt.UTC()
	}
	reply.OwnerPubKey = bytes.Clone(pub.Signing)
	if err := reply.validateFields(); err != nil {
		return ActionCardReply{}, err
	}
	reply.Signature = ed25519.Sign(owner.Signing, reply.signingBytes())
	if _, err := reply.MarshalJSONBounded(); err != nil {
		return ActionCardReply{}, err
	}
	return reply, nil
}

// Verify checks all reply fields, size cap, and embedded Ed25519 signature.
func (r ActionCardReply) Verify() error {
	if err := r.validateFields(); err != nil {
		return err
	}
	if len(r.Signature) != ed25519.SignatureSize {
		return errors.New("action_card_reply: invalid signature length")
	}
	if _, err := r.MarshalJSONBounded(); err != nil {
		return err
	}
	if !ed25519.Verify(ed25519.PublicKey(r.OwnerPubKey), r.signingBytes(), r.Signature) {
		return errors.New("action_card_reply: invalid Ed25519 signature")
	}
	return nil
}

// VerifyActionCardReply verifies that reply is validly Ed25519-signed by the
// exact expectedOwner public key and stays within <= MaxActionCardReplyBytes.
func VerifyActionCardReply(reply ActionCardReply, expectedOwner circuit.Public) error {
	if err := expectedOwner.Validate(); err != nil {
		return err
	}
	if err := reply.Verify(); err != nil {
		return err
	}
	if !bytes.Equal(reply.OwnerPubKey, expectedOwner.Signing) {
		return errors.New("action_card_reply: owner public key mismatch")
	}
	return nil
}

// ParseActionCardReplyWire parses an ActionCardReply from raw JSON or prefixed wire text.
func ParseActionCardReplyWire(text string) (ActionCardReply, bool, error) {
	body := text
	prefixed := false
	if strings.HasPrefix(text, ActionCardReplyWirePrefix) {
		body = strings.TrimPrefix(text, ActionCardReplyWirePrefix)
		prefixed = true
	} else {
		trimmed := strings.TrimSpace(text)
		if !strings.HasPrefix(trimmed, "{") {
			return ActionCardReply{}, false, nil
		}
		var probe struct {
			Schema string `json:"schema"`
		}
		if json.Unmarshal([]byte(trimmed), &probe) != nil || probe.Schema != ActionCardReplySchema {
			return ActionCardReply{}, false, nil
		}
		body = trimmed
	}
	if len(body) == 0 || len(body) > MaxActionCardReplyBytes {
		return ActionCardReply{}, true, fmt.Errorf("action_card_reply: invalid payload size %d", len(body))
	}
	var reply ActionCardReply
	if err := json.Unmarshal([]byte(body), &reply); err != nil {
		return ActionCardReply{}, true, err
	}
	if prefixed && reply.Schema == "" {
		reply.Schema = ActionCardReplySchema
	}
	if reply.Schema != ActionCardReplySchema {
		return ActionCardReply{}, true, errors.New("action_card_reply: unexpected schema")
	}
	return reply, true, nil
}

func validSafeToken(s string, maxRunes int, allowEmpty bool) bool {
	if s == "" {
		return allowEmpty
	}
	if !utf8.ValidString(s) || utf8.RuneCountInString(s) > maxRunes {
		return false
	}
	for _, r := range s {
		if unicode.IsSpace(r) || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return false
		}
	}
	return true
}

func validSafeLine(s string, maxRunes int, allowEmpty bool) bool {
	if s == "" {
		return allowEmpty
	}
	if !utf8.ValidString(s) || utf8.RuneCountInString(s) > maxRunes {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return false
		}
	}
	return true
}

func validSafeText(s string, maxRunes int, allowEmpty bool) bool {
	if s == "" {
		return allowEmpty
	}
	if !utf8.ValidString(s) || utf8.RuneCountInString(s) > maxRunes {
		return false
	}
	for _, r := range s {
		if r == '\n' || r == '\t' {
			continue
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return false
		}
	}
	return true
}
