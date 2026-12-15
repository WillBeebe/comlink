package decisions

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/WillBeebe/nexum/v3/circuit"
	"github.com/WillBeebe/nexum/v3/decision"
	"github.com/WillBeebe/nexum/v3/nex"
)

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

type endpoint struct {
	phone nex.Identity
	state circuit.State
	key   []byte
}

func newCall(t *testing.T) (endpoint, endpoint) {
	t.Helper()
	authority, err := circuit.NewIdentity()
	check(t, err)
	a, err := circuit.NewIdentity()
	check(t, err)
	b, err := circuit.NewIdentity()
	check(t, err)
	pa, err := a.Public()
	check(t, err)
	pb, err := b.Public()
	check(t, err)
	caller, err := circuit.Mint(authority, strings.Repeat("a", 128), pa)
	check(t, err)
	callee, err := circuit.Mint(authority, strings.Repeat("b", 128), pb)
	check(t, err)
	x, err := circuit.Ephemeral()
	check(t, err)
	y, err := circuit.Ephemeral()
	check(t, err)
	dial := circuit.Packet{
		Kind: "comlink.circuit", Type: "dial", Call: circuit.RandomID(), Epoch: circuit.RandomID(),
		From: caller.Number, To: callee.Number, Seq: 1, Key: x.PublicKey().Bytes(),
	}
	dial.Sign(a)
	ring, err := circuit.Open(caller, callee, dial)
	check(t, err)
	answer := circuit.Packet{
		Kind: dial.Kind, Type: "answer", Call: dial.Call, Epoch: dial.Epoch, From: callee.Number,
		To: caller.Number, Seq: 1, Previous: ring.Head, Key: y.PublicKey().Bytes(),
	}
	answer.Sign(b)
	one, err := circuit.Apply(ring, answer)
	check(t, err)
	two, err := circuit.Apply(ring, answer)
	check(t, err)
	ka, err := circuit.Key(x, answer.Key, one)
	check(t, err)
	kb, err := circuit.Key(y, dial.Key, two)
	check(t, err)
	return endpoint{a, one, ka}, endpoint{b, two, kb}
}

type fixture struct {
	src, dst *decision.Graph
	ids      []string
	author   nex.Identity
	pins     []nex.Public
	ledger   string
}

// The decision authors are independent of the two phone owners.
func graphs(t *testing.T, n int) fixture {
	t.Helper()
	var authors [2]nex.Identity
	pins := make([]nex.Public, 2)
	for i := range authors {
		key, err := nex.NewIdentity()
		check(t, err)
		authors[i] = key
		pins[i], err = key.Public()
		check(t, err)
	}
	ledger := nex.Hash("private ledger")
	src, err := decision.New(ledger, pins)
	check(t, err)
	dst, err := decision.New(ledger, pins)
	check(t, err)
	var heads [2]string
	var ids []string
	var nodes []decision.Node
	for i := range n {
		a := i % 2
		record := decision.Record{
			Ledger: ledger, Author: pins[a].ID(), Scope: nex.Hash("private scope"),
			Content: nex.Hash(i), Previous: heads[a],
		}
		if i > 0 {
			record.Parents = []string{ids[i-1]}
		}
		node, err := decision.Sign(authors[a], record)
		check(t, err)
		heads[a] = node.ID()
		ids = append(ids, heads[a])
		nodes = append(nodes, node)
	}
	check(t, src.Merge(nodes))
	return fixture{src, dst, ids, authors[0], pins, ledger}
}

func reject(t *testing.T, b endpoint, from string, packets []circuit.Packet, ids []string, g *decision.Graph, cause error) {
	t.Helper()
	before := nex.Hash(b.state)
	root := g.Root()
	r, s, err := Open(b.state, b.key, from, packets, ids, g)
	if err == nil || (cause != nil && !errors.Is(err, cause)) || (r != Receipt{}) ||
		nex.Hash(s) != before || nex.Hash(b.state) != before || root != g.Root() {
		t.Fatalf("rejection changed state or had wrong error: %v", err)
	}
}

func TestTwoEndpoints(t *testing.T) {
	a, b := newCall(t)
	f := graphs(t, 230)
	// The receiver already knows one node. Receipt covers all input.
	first, _ := f.src.Node(f.ids[0])
	check(t, f.dst.Merge([]decision.Node{first}))
	// The promised wire order need not be a topological order.
	slices.Reverse(f.ids)
	packets, want, sent, err := Seal(a.state, a.key, a.phone, f.src, f.ids)
	check(t, err)
	if len(packets) < 2 || want.Nodes != 230 || want.Packets != len(packets) {
		t.Fatal("expected a complete multi-packet receipt")
	}
	for i, p := range packets {
		if p.Seq != uint64(2+i) || p.Type != "say" || len(p.Body) > circuit.MaxText+28 ||
			bytes.Contains(p.Body, []byte(f.ledger)) || bytes.Contains(p.Body, []byte(want.Manifest)) {
			t.Fatal("wrong envelope or plaintext leak")
		}
	}
	// Marshal and decode at the opposite endpoint, with its own local pins.
	wire, err := json.Marshal(packets)
	check(t, err)
	var inbound []circuit.Packet
	check(t, json.Unmarshal(wire, &inbound))
	got, received, err := Open(b.state, b.key, b.state.Caller.Number, inbound, f.ids, f.dst)
	check(t, err)
	if got != want || f.src.Root() != f.dst.Root() || !reflect.DeepEqual(sent, received) ||
		sent.Head != a.state.Head || a.state.Sequences[a.state.Caller.Number] != 1 {
		t.Fatal("replicas, receipts or call states disagree")
	}
	reject(t, endpoint{b.phone, received, b.key}, got.From, packets, f.ids, f.dst, circuit.ErrInvalid)
	if _, _, err := SealReceipt(received, b.key, a.phone, got); err == nil {
		t.Fatal("sender confirmed itself")
	}
	ack, confirmed, err := SealReceipt(received, b.key, b.phone, got)
	check(t, err)
	falseReceipt := want
	falseReceipt.Transcript = nex.Hash("other transfer")
	if s, err := OpenReceipt(sent, a.key, ack, falseReceipt); err == nil || !reflect.DeepEqual(s, sent) {
		t.Fatal("receipt accepted for another transcript")
	}
	final, err := OpenReceipt(sent, a.key, ack, want)
	check(t, err)
	if !reflect.DeepEqual(final, confirmed) {
		t.Fatal("confirmation state diverged")
	}
	if s, err := OpenReceipt(final, a.key, ack, want); err == nil || !reflect.DeepEqual(s, final) {
		t.Fatal("receipt replay accepted")
	}
	// An older node on a new circuit sequence is idempotent. It cannot
	// rewind the receiver's author head or stand in for another expected ID.
	root := f.src.Root()
	old := f.ids[len(f.ids)-1:]
	back, _, _, err := Seal(confirmed, b.key, b.phone, f.dst, old)
	check(t, err)
	reject(t, endpoint{a.phone, final, a.key}, got.To, back, f.ids[:1], f.src, ErrBatch)
	_, _, err = Open(final, a.key, got.To, back, old, f.src)
	check(t, err)
	if f.src.Root() != root {
		t.Fatal("replay rewound the graph")
	}
}

func TestAtomicRejection(t *testing.T) {
	a, b := newCall(t)
	f := graphs(t, 230)
	packets, want, _, err := Seal(a.state, a.key, a.phone, f.src, f.ids)
	check(t, err)
	reject(t, b, want.From, packets[:1], f.ids, f.dst, ErrBatch)
	reject(t, b, want.From, packets[:1], f.ids[:1], f.dst, ErrBatch)
	reject(t, b, want.From, packets[1:], f.ids, f.dst, circuit.ErrInvalid)
	reject(t, b, want.From, packets, f.ids[1:], f.dst, ErrBatch)
	reject(t, b, want.To, packets, f.ids, f.dst, circuit.ErrInvalid)
	reject(t, b, want.From, append(slices.Clone(packets), packets[0]), f.ids, f.dst, circuit.ErrInvalid)
	swap := slices.Clone(f.ids)
	swap[1], swap[0] = swap[0], swap[1]
	reject(t, b, want.From, packets, swap, f.dst, ErrBatch)
	other, err := decision.New(f.ledger, f.pins[:1])
	check(t, err)
	reject(t, b, want.From, packets, f.ids, other, decision.ErrInvalid)
	other, err = decision.New(nex.Hash("another ledger"), f.pins)
	check(t, err)
	reject(t, b, want.From, packets, f.ids, other, decision.ErrInvalid)
	bad := slices.Clone(packets)
	tail := &bad[len(bad)-1]
	tail.Body = slices.Clone(tail.Body)
	tail.Body[0] ^= 1
	reject(t, b, want.From, bad, f.ids, f.dst, circuit.ErrInvalid)
	tail.Sign(a.phone) // Valid outer signature, invalid inner ciphertext.
	reject(t, b, want.From, bad, f.ids, f.dst, nil)
	wrong := b
	wrong.key = make([]byte, 32)
	reject(t, wrong, want.From, packets, f.ids, f.dst, nil)
}

func TestMissingParentAndConflictingHistory(t *testing.T) {
	a, b := newCall(t)
	f := graphs(t, 4)
	packets, want, _, err := Seal(a.state, a.key, a.phone, f.src, f.ids[1:])
	check(t, err)
	reject(t, b, want.From, packets, f.ids[1:], f.dst, decision.ErrMissing)
	root, _ := f.src.Node(f.ids[0])
	check(t, f.dst.Merge([]decision.Node{root}))
	_, _, err = Open(b.state, b.key, want.From, packets, f.ids[1:], f.dst)
	check(t, err)
	if f.dst.Root() != f.src.Root() {
		t.Fatal("could not resume after supplying missing parent")
	}

	fork, err := decision.New(f.ledger, f.pins)
	check(t, err)
	record := root.Record
	record.Content = nex.Hash("other genesis")
	conflict, err := decision.Sign(f.author, record)
	check(t, err)
	check(t, fork.Merge([]decision.Node{conflict}))
	all, _, _, err := Seal(a.state, a.key, a.phone, f.src, f.ids)
	check(t, err)
	reject(t, b, want.From, all, f.ids, fork, decision.ErrFork)
}

func TestAuthenticatedSenderCannotSmuggleExtraData(t *testing.T) {
	a, b := newCall(t)
	f := graphs(t, 2)
	one, _ := f.src.Node(f.ids[0])
	two, _ := f.src.Node(f.ids[1])
	ids := f.ids[:1]
	line, err := json.Marshal(one)
	check(t, err)
	other, err := json.Marshal(two)
	check(t, err)
	attempt := func(wanted []string, body string, cause error) {
		pin, err := header(wanted)
		check(t, err)
		p, _, err := seal(a.state, a.key, a.phone, []byte(batchTag+pin+"\n"+body))
		check(t, err)
		reject(t, b, p.From, []circuit.Packet{p}, wanted, f.dst, cause)
	}
	for _, body := range []string{"", string(line), string(line) + "\n\n", string(other) + "\n", string(line) + "\n" + string(other) + "\n",
		"{\"extra\":0," + string(line[1:]) + "\n", strings.Repeat("x", maxLine+1) + "\n"} {
		attempt(ids, body, ErrBatch)
	}
	attempt(f.ids, string(other)+"\n"+string(line)+"\n", ErrBatch)
	one.Signature[0] ^= 1
	line, err = json.Marshal(one)
	check(t, err)
	attempt([]string{one.ID()}, string(line)+"\n", decision.ErrInvalid)
}

func TestLimitsAndAtomicSeal(t *testing.T) {
	a, b := newCall(t)
	f := graphs(t, 150)
	for _, ids := range [][]string{nil, {"no"}, {f.ids[0], f.ids[0]}, make([]string, MaxNodes+1),
		append(slices.Clone(f.ids), nex.Hash("missing after first packet"))} {
		pp, r, state, err := Seal(a.state, a.key, a.phone, f.src, ids)
		if err == nil || pp != nil || r != (Receipt{}) || !reflect.DeepEqual(state, a.state) {
			t.Fatal("invalid send advanced state")
		}
	}
	if _, _, _, err := Seal(a.state, a.key, f.author, f.src, f.ids); err == nil {
		t.Fatal("ledger author spoke for caller")
	}
	reject(t, b, b.state.Caller.Number, make([]circuit.Packet, MaxPackets+1), f.ids, f.dst, ErrLimit)
}

func TestAggregateLimit(t *testing.T) {
	a, b := newCall(t)
	f := graphs(t, 0)
	var nodes []decision.Node
	var previous string
	// Valid dense subgraph exceeds the plaintext budget before either
	// the packet or node count limit is reached.
	for i := range 630 {
		record := decision.Record{Ledger: f.ledger, Author: f.pins[0].ID(), Scope: nex.Hash("dense"),
			Content: nex.Hash(i), Previous: previous, Parents: f.ids[:min(max(0, i-1), decision.MaxParents)]}
		node, err := decision.Sign(f.author, record)
		check(t, err)
		nodes = append(nodes, node)
		previous = node.ID()
		f.ids = append(f.ids, previous)
	}
	check(t, f.src.Merge(nodes))
	if ps, r, s, err := Seal(a.state, a.key, a.phone, f.src, f.ids); !errors.Is(err, ErrLimit) || ps != nil || r != (Receipt{}) || !reflect.DeepEqual(s, a.state) {
		t.Fatalf("sender limit failed: %v", err)
	}
	// An authenticated peer may send more than its own library allows.
	manifest, err := header(f.ids)
	check(t, err)
	s := a.state
	var packets []circuit.Packet
	for len(nodes) > 0 {
		var buf bytes.Buffer
		buf.WriteString(batchTag + manifest + "\n")
		for len(nodes) > 0 {
			data, err := json.Marshal(nodes[0])
			check(t, err)
			if buf.Len()+len(data)+1 > circuit.MaxText {
				break
			}
			buf.Write(data)
			buf.WriteByte('\n')
			nodes = nodes[1:]
		}
		p, next, err := seal(s, a.key, a.phone, buf.Bytes())
		check(t, err)
		s = next
		packets = append(packets, p)
	}
	if len(packets) > MaxPackets {
		t.Fatal("test reached packet limit first")
	}
	reject(t, b, b.state.Caller.Number, packets, f.ids, f.dst, ErrLimit)
}
