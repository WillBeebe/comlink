package obligations

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/WillBeebe/nexum/v3/circuit"
	"github.com/WillBeebe/nexum/v3/nex"
	"github.com/WillBeebe/nexum/v3/obligation"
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

type journal struct {
	spec    obligation.Spec
	actors  [3]nex.Identity
	entries []obligation.Entry
	head    string
}

func fresh(t *testing.T) *journal {
	t.Helper()
	j := &journal{spec: obligation.Spec{Nonce: nex.Hash("instance"), Policy: nex.Hash("policy")}}
	for i := range j.actors {
		id, err := nex.NewIdentity()
		check(t, err)
		pub, err := id.Public()
		check(t, err)
		j.actors[i] = id
		j.spec.Members = append(j.spec.Members, pub)
	}
	j.spec.Referee = j.spec.Members[2].ID()
	j.add(t, 0, obligation.Action{Kind: obligation.Originate, Terms: nex.Hash("signed terms"), Priority: 5})
	return j
}

func (j *journal) add(t *testing.T, who int, a obligation.Action) {
	t.Helper()
	e, err := obligation.Sign(j.spec, j.entries, j.head, j.actors[who], a)
	check(t, err)
	j.entries = append(j.entries, e)
	j.head = e.ID()
}

func (j *journal) send(t *testing.T, a endpoint, base string) ([]circuit.Packet, Receipt, circuit.State) {
	t.Helper()
	packets, want, next, err := Seal(a.state, a.key, a.phone, j.spec, j.entries, base, j.head)
	check(t, err)
	wire, err := json.Marshal(packets)
	check(t, err)
	for _, v := range []string{j.spec.ID(), j.head, j.entries[0].Action.Terms} {
		if bytes.Contains(wire, []byte(v)) {
			t.Fatal("cleartext commitment")
		}
	}
	var delivered []circuit.Packet
	check(t, json.Unmarshal(wire, &delivered))
	return delivered, want, next
}

type replica struct {
	entries         []obligation.Entry
	head            string
	writes          int
	loadErr, casErr error
}

func (r *replica) Load() ([]obligation.Entry, string, error) {
	return r.entries, r.head, r.loadErr
}

func (r *replica) CompareAndSwap(old string, entries []obligation.Entry, head string) error {
	r.writes++
	if old != r.head {
		return obligation.ErrStale
	}
	if r.casErr != nil {
		return r.casErr
	}
	r.entries, r.head = entries, head
	return nil
}

func reject(t *testing.T, b endpoint, packets []circuit.Packet, spec obligation.Spec, base, head string, dst Store, want error) {
	t.Helper()
	p, next, err := Receive(b.state, b.key, b.phone, packets, spec, base, head, dst)
	if err == nil || want != nil && !errors.Is(err, want) || !reflect.DeepEqual(p, circuit.Packet{}) || !reflect.DeepEqual(next, b.state) {
		t.Fatalf("expected rejection %v without receipt or circuit changes, got %v", want, err)
	}
}

func TestMultiPacketAtomicAndReceipt(t *testing.T) {
	a, b := newCall(t)
	j := fresh(t)
	for i := 1; i < 110; i++ {
		j.add(t, i%2, obligation.Action{Kind: obligation.Originate, Priority: 7, Terms: nex.Hash(i)})
	}
	// Send in the reverse direction to exercise both phone roles.
	packets, want, sent := j.send(t, b, "")
	if len(packets) < 2 || want.Entries != len(j.entries) || want.Packets != len(packets) {
		t.Fatal("expected a complete multi-packet transfer")
	}
	dst := new(replica)
	reject(t, a, packets[:len(packets)-1], j.spec, "", j.head, dst, ErrBatch)
	reject(t, a, packets[1:], j.spec, "", j.head, dst, circuit.ErrInvalid)
	changed := slices.Clone(packets)
	tail := &changed[len(changed)-1]
	tail.Body = slices.Clone(tail.Body)
	tail.Body[0] ^= 1
	reject(t, a, changed, j.spec, "", j.head, dst, circuit.ErrInvalid)
	if dst.writes != 0 {
		t.Fatal("partial commit")
	}
	ack, received, err := Receive(a.state, a.key, a.phone, packets, j.spec, "", j.head, dst)
	check(t, err)
	if dst.writes != 1 || !reflect.DeepEqual(dst.entries, j.entries) {
		t.Fatal("incomplete commit")
	}
	// Never accept a self-confirmation, an earlier sender state or a receipt
	// for different ciphertext, even with the identical ledger and head.
	reflected, _, err := seal(sent, b.key, b.phone, want.confirmation())
	check(t, err)
	otherTranscript, otherBase, otherCount := want, want, want
	otherTranscript.Transcript = nex.Hash("other transcript")
	otherBase.Base = j.entries[0].ID()
	otherCount.Entries--
	for _, bad := range []struct {
		s   circuit.State
		ack circuit.Packet
		r   Receipt
	}{
		{sent, reflected, want},
		{b.state, ack, want},
		{sent, ack, otherTranscript},
		{sent, ack, otherBase},
		{sent, ack, otherCount},
	} {
		state, err := OpenReceipt(bad.s, b.key, bad.ack, bad.r)
		if err == nil || !reflect.DeepEqual(state, bad.s) {
			t.Fatal("unexpected receipt accepted")
		}
	}
	final, err := OpenReceipt(sent, b.key, ack, want)
	check(t, err)
	if !reflect.DeepEqual(final, received) {
		t.Fatal("endpoints diverged")
	}
	if _, err := OpenReceipt(final, b.key, ack, want); err == nil {
		t.Fatal("replayed acknowledgment accepted")
	}
	a.state = received
	reject(t, a, packets, j.spec, "", j.head, dst, circuit.ErrInvalid)
	if dst.writes != 1 {
		t.Fatal("packet replay reached storage")
	}
}

func TestIndependentPinsAndCanonicalEntries(t *testing.T) {
	a, b := newCall(t)
	j := fresh(t)
	packets, _, _ := j.send(t, a, "")
	dst := new(replica)
	reject(t, a, packets, j.spec, "", j.head, dst, circuit.ErrInvalid)
	reject(t, b, packets, j.spec, "", nex.Hash("unapproved head"), dst, ErrBatch)
	reject(t, b, packets, j.spec, nex.Hash("other base"), j.head, dst, ErrBatch)
	other := j.spec
	other.Policy = nex.Hash("another policy")
	reject(t, b, packets, other, "", j.head, dst, ErrBatch)
	other = j.spec
	other.Members = slices.Clone(other.Members)
	other.Members[0], other.Members[1] = other.Members[1], other.Members[0]
	reject(t, b, packets, other, "", j.head, dst, ErrBatch)
	wrong := b
	wrong.key = make([]byte, len(b.key))
	reject(t, wrong, packets, j.spec, "", j.head, dst, nil)
	reject(t, b, nil, j.spec, "", j.head, dst, ErrBatch)
	reject(t, b, make([]circuit.Packet, MaxPackets+1), j.spec, "", j.head, dst, ErrLimit)
	reject(t, b, packets, j.spec, "", j.head, nil, ErrBatch)
	if _, err := decode([]byte("{}\n"), make([]obligation.Entry, MaxEntries)); !errors.Is(err, ErrLimit) {
		t.Fatal("entry limit")
	}
	if _, err := decode(append(bytes.Repeat([]byte{'x'}, maxLine+1), '\n'), nil); !errors.Is(err, ErrBatch) {
		t.Fatal("line limit")
	}
	// An authenticated phone may still supply a noncanonical encoding or
	// change signed terms without changing the ID of the underlying node.
	line, err := json.Marshal(j.entries[0])
	check(t, err)
	altered := j.entries[0]
	altered.Action.Priority++
	bad, err := json.Marshal(altered)
	check(t, err)
	for _, body := range []string{"", string(line), string(line) + " \n", "{\"extra\":true," + string(line[1:]) + "\n", "{\"action\":{}," + string(line[1:]) + "\n", string(bad) + "\n"} {
		p, _, err := seal(a.state, a.key, a.phone, append(header(j.spec.ID(), "", j.head), body...))
		check(t, err)
		reject(t, b, []circuit.Packet{p}, j.spec, "", j.head, dst, nil)
	}
	if dst.writes != 0 {
		t.Fatal("unapproved or ambiguous transfer reached commit")
	}
	packets, want, next, err := Seal(a.state, a.key, a.phone, j.spec, []obligation.Entry{altered}, "", j.head)
	if err == nil || len(packets) != 0 || want != (Receipt{}) || !reflect.DeepEqual(next, a.state) {
		t.Fatal("sender emitted unverified history")
	}
	if _, _, _, err := Seal(a.state, a.key, a.phone, j.spec, j.entries, nex.Hash("missing base"), j.head); !errors.Is(err, ErrPrefix) {
		t.Fatal("sender accepted missing base")
	}
}

func TestPrefixAndFailedCommit(t *testing.T) {
	a, b := newCall(t)
	j := fresh(t)
	base := j.head
	stale, _, _ := j.send(t, a, "")
	fork := *j
	fork.entries = slices.Clone(j.entries)
	j.add(t, 0, obligation.Action{Kind: obligation.Delegate, Duty: base, Peer: j.spec.Members[1].ID()})
	suffix, _, _ := j.send(t, a, base)
	reject(t, b, suffix, j.spec, base, j.head, new(replica), ErrPrefix)
	dst := &replica{entries: j.entries, head: j.head}
	reject(t, b, stale, j.spec, "", base, dst, ErrPrefix)
	fork.add(t, 1, obligation.Action{Kind: obligation.Originate, Terms: nex.Hash("competing branch"), Priority: 6})
	forkPackets, _, _ := fork.send(t, a, base)
	reject(t, b, forkPackets, j.spec, base, fork.head, dst, ErrPrefix)
	broken := &replica{entries: slices.Clone(j.entries), head: j.head}
	broken.entries[0].Action.Priority++
	reject(t, b, suffix, j.spec, base, j.head, broken, obligation.ErrInvalid)
	diskErr := errors.New("disk unavailable")
	reject(t, b, suffix, j.spec, base, j.head, &replica{loadErr: diskErr}, diskErr)
	if dst.writes != 0 || broken.writes != 0 {
		t.Fatal("invalid prefix reached commit")
	}
	// Even an exact retry must recheck the head under lock.
	dst.casErr = obligation.ErrStale
	reject(t, b, suffix, j.spec, base, j.head, dst, obligation.ErrStale)
	if dst.writes != 1 {
		t.Fatal("missing retry CAS")
	}
	dst.casErr = diskErr
	j.add(t, 1, obligation.Action{Kind: obligation.Accept, Duty: base})
	overlap, _, _ := j.send(t, a, base)
	reject(t, b, overlap, j.spec, base, j.head, dst, diskErr)
	if dst.writes != 2 || len(dst.entries) != 2 {
		t.Fatal("commit failure changed replica")
	}
	dst.casErr = nil
	_, _, err := Receive(b.state, b.key, b.phone, overlap, j.spec, base, j.head, dst)
	check(t, err)
	if dst.writes != 3 || !reflect.DeepEqual(dst.entries, j.entries) {
		t.Fatal("overlapping suffix did not extend verified prefix")
	}
}
