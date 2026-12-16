// Package decisions carries signed Nexum decision nodes over an accepted
// Comlink call. The exchange never sees the node IDs. Both endpoints supply
// their own graph and exact ordered list. No circuit grants ledger authority.
package decisions

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"

	"github.com/WillBeebe/nexum/v3/circuit"
	"github.com/WillBeebe/nexum/v3/decision"
	"github.com/WillBeebe/nexum/v3/nex"
)

const (
	MaxNodes   = 4096
	MaxBytes   = 8 << 20 // Plaintext across all packets, including framing.
	MaxPackets = 192
	maxLine    = 20 << 10 // One node with 256 parent IDs fits in a line.
	batchTag   = "comlink-decisions/v1\n"
	receiptTag = "comlink-decisions/receipt/v1\n"
)

var (
	ErrBatch = errors.New("decisions: invalid batch or unexpected manifest")
	ErrLimit = errors.New("decisions: transfer limit exceeded")
)

// Receipt describes one entire transfer, including already known nodes.
// Manifest commits to the ordered node IDs. Transcript commits to the exact
// signed encrypted packets. A Receipt is a local expectation until the
// counterparty confirms it with a signed, encrypted return packet.
type Receipt struct {
	Call, From, To, Manifest, Transcript string
	Nodes, Packets                       int
}

func digest(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func header(ids []string) (string, error) {
	if len(ids) == 0 {
		return "", ErrBatch
	}
	if len(ids) > MaxNodes {
		return "", ErrLimit
	}
	seen := make(map[string]bool, len(ids))
	for _, id := range ids {
		if !digest(id) || seen[id] {
			return "", ErrBatch
		}
		seen[id] = true
	}
	return nex.Hash(struct {
		Domain string
		IDs    []string
	}{"comlink-decisions/manifest/v1", ids}), nil
}

func receipt(packets []circuit.Packet, manifest string, count int) Receipt {
	hashes := make([]string, len(packets))
	for i, p := range packets {
		hashes[i] = nex.Hash(p)
	}
	p := packets[0]
	return Receipt{
		Call: p.Call, From: p.From, To: p.To, Manifest: manifest,
		Transcript: nex.Hash(struct {
			Domain       string
			PacketHashes []string
		}{"comlink-decisions/transcript/v1", hashes}),
		Nodes: count, Packets: len(packets),
	}
}

func seal(s circuit.State, key []byte, author nex.Identity, plain []byte) (circuit.Packet, circuit.State, error) {
	pub, err := author.Public()
	if err != nil || s.Phase != "accepted" || bytes.Equal(s.Caller.Owner.Signing, s.Callee.Owner.Signing) {
		return circuit.Packet{}, s, circuit.ErrInvalid
	}
	from, to := s.Caller, s.Callee
	if pub.ID() == to.Owner.ID() {
		from, to = to, from
	}
	if pub.ID() != from.Owner.ID() {
		return circuit.Packet{}, s, circuit.ErrInvalid
	}
	p := circuit.Packet{
		Kind: "comlink.circuit", Type: "say", Epoch: s.Dial.Epoch,
		Call: s.ID, From: from.Number, To: to.Number,
		Seq: s.Sequences[from.Number] + 1, Previous: s.Head,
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

// Seal packs exactly ids, in order, from the sender's verified replica.
// Each signed node stays within a packet. Errors return no packets and
// preserve s. Serialize state transitions at each endpoint.
func Seal(s circuit.State, key []byte, sender nex.Identity, src *decision.Graph, ids []string) ([]circuit.Packet, Receipt, circuit.State, error) {
	manifest, err := header(ids)
	if err != nil {
		return nil, Receipt{}, s, err
	}
	if src == nil {
		return nil, Receipt{}, s, ErrBatch
	}
	prefix := []byte(batchTag + manifest + "\n")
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
		next = state
		packets = append(packets, p)
		buf.Reset()
		buf.Write(prefix)
		return nil
	}
	for _, id := range ids {
		node, ok := src.Node(id)
		if !ok {
			return nil, Receipt{}, s, decision.ErrMissing
		}
		line, err := json.Marshal(node)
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
	return packets, receipt(packets, manifest, len(ids)), next, nil
}

// Open authenticates the entire transfer from the expected phone number.
// Supply independently approved ids and a replica with locally pinned ledger
// and authors. A dependency may occur in this batch or already exist in dst.
// Only one atomic Graph.Merge runs after the last expected node. Any failure,
// including decision.ErrMissing, leaves dst and s unchanged.
func Open(s circuit.State, key []byte, from string, packets []circuit.Packet, ids []string, dst *decision.Graph) (Receipt, circuit.State, error) {
	manifest, err := header(ids)
	if err != nil {
		return Receipt{}, s, err
	}
	if len(packets) > MaxPackets {
		return Receipt{}, s, ErrLimit
	}
	if dst == nil || len(packets) == 0 || len(packets) > len(ids) {
		return Receipt{}, s, ErrBatch
	}
	prefix := []byte(batchTag + manifest + "\n")
	next, total := s, 0
	nodes := make([]decision.Node, 0, len(ids))
	for _, packet := range packets {
		plain, state, err := open(next, key, from, packet)
		if err != nil {
			return Receipt{}, s, err
		}
		next = state
		total += len(plain)
		if total > MaxBytes {
			return Receipt{}, s, ErrLimit
		}
		body, ok := bytes.CutPrefix(plain, prefix)
		if !ok || len(body) == 0 {
			return Receipt{}, s, ErrBatch
		}
		for len(body) > 0 {
			line, rest, ok := bytes.Cut(body, []byte{'\n'})
			if !ok || len(line) == 0 || len(line) > maxLine || len(nodes) >= len(ids) {
				return Receipt{}, s, ErrBatch
			}
			var node decision.Node
			if json.Unmarshal(line, &node) != nil || len(node.Record.Parents) > decision.MaxParents || node.ID() != ids[len(nodes)] {
				return Receipt{}, s, ErrBatch
			}
			// Reject extra fields, duplicate keys and alternate encodings.
			canonical, err := json.Marshal(node)
			if err != nil || !bytes.Equal(line, canonical) {
				return Receipt{}, s, ErrBatch
			}
			nodes = append(nodes, node)
			body = rest
		}
	}
	if len(nodes) != len(ids) {
		return Receipt{}, s, ErrBatch
	}
	r := receipt(packets, manifest, len(nodes))
	if err := dst.Merge(nodes); err != nil {
		return Receipt{}, s, err
	}
	return r, next, nil
}

func (r Receipt) valid(s circuit.State) bool {
	return r.Call == s.ID && r.Nodes > 0 && r.Nodes <= MaxNodes && r.Packets > 0 && r.Packets <= MaxPackets && r.Packets <= r.Nodes &&
		digest(r.Manifest) && digest(r.Transcript) &&
		((r.From == s.Caller.Number && r.To == s.Callee.Number) || (r.From == s.Callee.Number && r.To == s.Caller.Number))
}

func (r Receipt) confirmation() []byte {
	return []byte(receiptTag + nex.Hash(r))
}

// SealReceipt confirms the receiver's Open result back to the sender.
// Acknowledgment attests to receipt only. No work or authority is granted.
func SealReceipt(s circuit.State, key []byte, receiver nex.Identity, got Receipt) (circuit.Packet, circuit.State, error) {
	if !got.valid(s) {
		return circuit.Packet{}, s, ErrBatch
	}
	p, next, err := seal(s, key, receiver, got.confirmation())
	if err != nil {
		return circuit.Packet{}, s, err
	}
	if p.From != got.To {
		return circuit.Packet{}, s, ErrBatch
	}
	return p, next, nil
}

// OpenReceipt verifies the receiver's confirmation against Seal's local receipt.
func OpenReceipt(s circuit.State, key []byte, p circuit.Packet, want Receipt) (circuit.State, error) {
	if !want.valid(s) {
		return s, ErrBatch
	}
	plain, next, err := open(s, key, want.To, p)
	if err != nil {
		return s, err
	}
	if !bytes.Equal(plain, want.confirmation()) {
		return s, ErrBatch
	}
	return next, nil
}
