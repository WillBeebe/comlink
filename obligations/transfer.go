// Package obligations carries signed Nexum responsibilities over an accepted
// Comlink call. The receiver pins its own ledger and checkpoints, verifies the
// signed history, and commits it locally before acknowledging delivery.
package obligations

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"regexp"
	"slices"

	"github.com/WillBeebe/nexum/v3/circuit"
	"github.com/WillBeebe/nexum/v3/decision"
	"github.com/WillBeebe/nexum/v3/nex"
	"github.com/WillBeebe/nexum/v3/obligation"
)

const (
	MaxEntries = 4096    // Per transfer. Longer ledgers use successive checkpoints.
	MaxBytes   = 8 << 20 // Plaintext across all packets, including framing.
	MaxPackets = 192
	maxLine    = 20 << 10
	batchTag   = "comlink-obligations/v1\n"
	receiptTag = "comlink-obligations/receipt/v1\n"
)

var (
	ErrBatch   = errors.New("obligations: invalid batch or unexpected checkpoint")
	ErrLimit   = errors.New("obligations: transfer limit exceeded")
	ErrPrefix  = errors.New("obligations: missing base, stale history or fork")
	ErrReceipt = errors.New("obligations: unexpected receipt")
	digest     = regexp.MustCompile("^[0-9a-f]{64}$")
)

// Store is implemented by Nexum's obligation.Store. CompareAndSwap must
// recheck previous atomically, preserve every old entry, and return success
// only after the complete verified history is durable. An exact retry still
// compares the current head under the same lock.
type Store interface {
	Load() ([]obligation.Entry, string, error)
	CompareAndSwap(previous string, entries []obligation.Entry, head string) error
}

// Newer Nexum stores can verify and admit a range under a single lock.
type suffixStore interface {
	ApplySuffix(ledger, base, head string, entries []obligation.Entry) error
}

// Receipt is the sender's local expectation for one transfer. Base is
// exclusive and Head is inclusive. Transcript binds the exact signed packets.
type Receipt struct {
	Call, From, To, Ledger, Base, Head, Transcript string
	Entries, Packets                               int
	LastSeq                                        uint64
}

func validRange(base, head string) bool {
	return base != head && (base == "" || digest.MatchString(base)) && digest.MatchString(head)
}

func header(ledger, base, head string) []byte {
	return []byte(batchTag + nex.Hash([]string{ledger, base, head}) + "\n")
}

func receipt(packets []circuit.Packet, ledger, base, head string, count int) Receipt {
	hashes := make([]string, len(packets))
	for i, p := range packets {
		hashes[i] = nex.Hash(p)
	}
	p := packets[0]
	return Receipt{
		Call: p.Call, From: p.From, To: p.To, Ledger: ledger, Base: base, Head: head,
		Transcript: nex.Hash(hashes), Entries: count, Packets: len(packets), LastSeq: packets[len(packets)-1].Seq,
	}
}

func (r Receipt) confirmation() []byte {
	return []byte(receiptTag + nex.Hash(r))
}

func endpoints(s circuit.State, author nex.Identity) (local, peer string, err error) {
	pub, err := author.Public()
	if err != nil || s.Phase != "accepted" || bytes.Equal(s.Caller.Owner.Signing, s.Callee.Owner.Signing) {
		return "", "", circuit.ErrInvalid
	}
	switch pub.ID() {
	case s.Caller.Owner.ID():
		return s.Caller.Number, s.Callee.Number, nil
	case s.Callee.Owner.ID():
		return s.Callee.Number, s.Caller.Number, nil
	}
	return "", "", circuit.ErrInvalid
}

func seal(s circuit.State, key []byte, author nex.Identity, plain []byte) (circuit.Packet, circuit.State, error) {
	from, to, err := endpoints(s, author)
	if err != nil {
		return circuit.Packet{}, s, err
	}
	p := circuit.Packet{
		Kind: "comlink.circuit", Type: "say", Epoch: s.Dial.Epoch,
		Call: s.ID, From: from, To: to, Seq: s.Sequences[from] + 1, Previous: s.Head,
	}
	if err := circuit.Seal(key, plain, &p, author); err != nil {
		return circuit.Packet{}, s, err
	}
	next, err := circuit.Apply(s, p)
	if err != nil {
		return circuit.Packet{}, s, err
	}
	return p, next, nil
}

func open(s circuit.State, key []byte, from string, p circuit.Packet) ([]byte, circuit.State, error) {
	if p.Type != "say" || p.From != from || len(p.Key) != 0 || len(p.Signature) != ed25519.SignatureSize ||
		bytes.Equal(s.Caller.Owner.Signing, s.Callee.Owner.Signing) {
		return nil, s, circuit.ErrInvalid
	}
	next, err := circuit.Apply(s, p)
	if err != nil {
		return nil, s, err
	}
	owner := s.Caller.Owner
	if from == s.Callee.Number {
		owner = s.Callee.Owner
	}
	plain, err := circuit.Unseal(key, p, owner)
	if err != nil {
		return nil, s, err
	}
	return plain, next, nil
}

// offset returns the length of the prefix committed by base in a verified history.
func offset(history []obligation.Entry, base string) (int, error) {
	if base == "" {
		return 0, nil
	}
	for i := len(history) - 1; i >= 0; i-- {
		if history[i].ID() == base {
			return i + 1, nil
		}
	}
	return 0, ErrPrefix
}

// Seal verifies the complete history through head, then encrypts only the
// entries after base ("" for genesis). Use a prefix ending at an approved
// intermediate head to split a long history. Keep the returned expectation
// locally for OpenReceipt. On error no packets or state changes escape.
func Seal(s circuit.State, key []byte, sender nex.Identity, spec obligation.Spec, history []obligation.Entry, base, head string) ([]circuit.Packet, Receipt, circuit.State, error) {
	if !validRange(base, head) {
		return nil, Receipt{}, s, ErrBatch
	}
	if _, err := obligation.Verify(spec, history, head); err != nil {
		return nil, Receipt{}, s, err
	}
	start, err := offset(history, base)
	if err != nil {
		return nil, Receipt{}, s, err
	}
	entries := history[start:]
	if len(entries) > MaxEntries {
		return nil, Receipt{}, s, ErrLimit
	}
	ledger := spec.ID()
	prefix := header(ledger, base, head)
	buf := bytes.NewBuffer(make([]byte, 0, circuit.MaxText))
	buf.Write(prefix)
	next, total := s, 0
	var packets []circuit.Packet
	flush := func() error {
		total += buf.Len()
		if len(packets) >= MaxPackets || total > MaxBytes {
			return ErrLimit
		}
		p, state, err := seal(next, key, sender, buf.Bytes())
		if err != nil {
			return err
		}
		packets = append(packets, p)
		next = state
		buf.Reset()
		buf.Write(prefix)
		return nil
	}
	for _, entry := range entries {
		line, err := json.Marshal(entry)
		if err != nil || len(line) > maxLine {
			return nil, Receipt{}, s, ErrBatch
		}
		if buf.Len()+len(line)+1 > circuit.MaxText {
			if err := flush(); err != nil {
				return nil, Receipt{}, s, err
			}
		}
		buf.Write(line)
		buf.WriteByte('\n')
	}
	if err := flush(); err != nil {
		return nil, Receipt{}, s, err
	}
	return packets, receipt(packets, ledger, base, head, len(entries)), next, nil
}

func decode(body []byte, entries []obligation.Entry) ([]obligation.Entry, error) {
	if len(body) == 0 {
		return nil, ErrBatch
	}
	for len(body) > 0 {
		if len(entries) >= MaxEntries {
			return nil, ErrLimit
		}
		line, rest, ok := bytes.Cut(body, []byte{'\n'})
		if !ok || len(line) == 0 || len(line) > maxLine {
			return nil, ErrBatch
		}
		var entry obligation.Entry
		if json.Unmarshal(line, &entry) != nil {
			return nil, ErrBatch
		}
		// Reject duplicate keys, extra fields, and alternate encodings.
		canonical, err := json.Marshal(entry)
		if err != nil || !bytes.Equal(line, canonical) {
			return nil, ErrBatch
		}
		entries = append(entries, entry)
		body = rest
	}
	return entries, nil
}

func commit(dst Store, spec obligation.Spec, base, head string, entries []obligation.Entry) error {
	// Restrict this path to Nexum itself. A custom store, including a wrapper
	// embedding *obligation.Store, must retain its own Load and CAS behavior.
	if store, ok := dst.(*obligation.Store); ok {
		if store == nil {
			return ErrBatch
		}
		if atomic, ok := any(store).(suffixStore); ok {
			err := atomic.ApplySuffix(spec.ID(), base, head, entries)
			switch {
			case errors.Is(err, obligation.ErrStale):
				return errors.Join(ErrPrefix, err)
			case errors.Is(err, decision.ErrLimit):
				return errors.Join(ErrLimit, err)
			default:
				return err
			}
		}
	}
	local, previous, err := dst.Load()
	if err != nil {
		return err
	}
	if _, err := obligation.Verify(spec, local, previous); err != nil {
		return err
	}
	start, err := offset(local, base)
	if err != nil {
		return err
	}
	if start+len(entries) > decision.MaxNodes {
		return ErrLimit
	}
	// Allow overlap after a lost acknowledgment, but never rewind or replace.
	if len(local) > start+len(entries) {
		return ErrPrefix
	}
	for i, e := range local[start:] {
		if entries[i].ID() != e.ID() {
			return ErrPrefix
		}
	}
	history := slices.Concat(local[:start], entries)
	if _, err := obligation.Verify(spec, history, head); err != nil {
		return err
	}
	return dst.CompareAndSwap(previous, history, head)
}

// Receive accepts one contiguous transfer from the other phone. Supply
// independently trusted spec, base and head. An empty base means genesis.
// Only a successful durable compare-and-swap permits a signed acknowledgment.
// On errors retain s and check the store before retrying on a fresh call.
func Receive(s circuit.State, key []byte, receiver nex.Identity, packets []circuit.Packet, spec obligation.Spec, base, head string, dst Store) (circuit.Packet, circuit.State, error) {
	if len(packets) > MaxPackets {
		return circuit.Packet{}, s, ErrLimit
	}
	if dst == nil || len(packets) == 0 || !validRange(base, head) {
		return circuit.Packet{}, s, ErrBatch
	}
	_, from, err := endpoints(s, receiver)
	if err != nil {
		return circuit.Packet{}, s, err
	}
	ledger := spec.ID()
	prefix := header(ledger, base, head)
	next, total := s, 0
	var entries []obligation.Entry
	for _, p := range packets {
		plain, state, err := open(next, key, from, p)
		if err != nil {
			return circuit.Packet{}, s, err
		}
		next = state
		total += len(plain)
		if total > MaxBytes {
			return circuit.Packet{}, s, ErrLimit
		}
		body, ok := bytes.CutPrefix(plain, prefix)
		if !ok {
			return circuit.Packet{}, s, ErrBatch
		}
		entries, err = decode(body, entries)
		if err != nil {
			return circuit.Packet{}, s, err
		}
	}
	if entries[len(entries)-1].ID() != head {
		return circuit.Packet{}, s, ErrBatch
	}
	if err := commit(dst, spec, base, head, entries); err != nil {
		return circuit.Packet{}, s, err
	}
	r := receipt(packets, ledger, base, head, len(entries))
	p, final, err := seal(next, key, receiver, r.confirmation())
	if err != nil {
		return circuit.Packet{}, s, err
	}
	return p, final, nil
}

// OpenReceipt authenticates the other phone's acknowledgment against the
// expectation returned by Seal. Serialize transfers on each endpoint.
func OpenReceipt(s circuit.State, key []byte, p circuit.Packet, want Receipt) (circuit.State, error) {
	if want.Call != s.ID || want.To != p.From || want.From != p.To ||
		want.Entries < 1 || want.Entries > MaxEntries || want.Packets < 1 || want.Packets > MaxPackets || want.Packets > want.Entries ||
		want.LastSeq <= uint64(want.Packets) || s.Sequences[want.From] != want.LastSeq ||
		!validRange(want.Base, want.Head) || !digest.MatchString(want.Ledger) || !digest.MatchString(want.Transcript) {
		return s, ErrReceipt
	}
	plain, next, err := open(s, key, want.To, p)
	if err != nil {
		return s, err
	}
	if !bytes.Equal(plain, want.confirmation()) {
		return s, ErrReceipt
	}
	return next, nil
}
