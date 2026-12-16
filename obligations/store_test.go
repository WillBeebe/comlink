//go:build linux || darwin

package obligations

import (
	"reflect"
	"testing"

	"github.com/WillBeebe/nexum/v3/nex"
	"github.com/WillBeebe/nexum/v3/obligation"
)

// The phone owners, creditor, performer and referee are five distinct signers.
// Reopen the recipient's disk store before every acknowledgment is consumed.
func TestRestartForfeitAndRepair(t *testing.T) {
	j := fresh(t)
	dir := t.TempDir()
	creditor := j.spec.Members[0].ID()
	worker := j.spec.Members[1].ID()
	pair := obligation.Pair{Creditor: creditor, Performer: worker}
	duty := j.head
	j.add(t, 0, obligation.Action{Kind: obligation.Delegate, Duty: duty, Peer: worker})
	j.add(t, 1, obligation.Action{Kind: obligation.Accept, Duty: duty})
	j.add(t, 1, obligation.Action{Kind: obligation.Deliver, Duty: duty, Evidence: nex.Hash("first attempt")})
	j.add(t, 0, obligation.Action{Kind: obligation.Confirm, Duty: duty})
	j.add(t, 2, obligation.Action{Kind: obligation.Fail, Duty: duty, Evidence: nex.Hash("failed check")})
	charge := j.head

	deliver := func(base string, count int) obligation.State {
		t.Helper()
		a, b := newCall(t)
		store, err := obligation.Open(dir, j.spec)
		check(t, err)
		packets, want, sent := j.send(t, a, base)
		if want.Base != base || want.Head != j.head || want.Entries != count {
			t.Fatal("unexpected suffix")
		}
		ack, received, err := Receive(b.state, b.key, b.phone, packets, j.spec, base, j.head, store)
		check(t, err)
		reopened, err := obligation.Open(dir, j.spec)
		check(t, err)
		entries, head, err := reopened.Load()
		check(t, err)
		if head != j.head || !reflect.DeepEqual(entries, j.entries) {
			t.Fatal("restart lost history")
		}
		state, err := obligation.Verify(j.spec, entries, j.head)
		check(t, err)
		final, err := OpenReceipt(sent, a.key, ack, want)
		check(t, err)
		if !reflect.DeepEqual(final, received) {
			t.Fatal("endpoints diverged")
		}
		return state
	}

	for i := 0; i < 2; i++ {
		s := deliver("", 6)
		if s.Costs[creditor] != 1 || s.Duties[duty].Priority != 5 || s.Duties[duty].Status != obligation.Broken ||
			s.Relations[pair].FalseConfirmations != 1 || s.Relations[pair].Failed != 1 {
			t.Fatal("breach or capacity lost or duplicated")
		}
	}
	slot := nex.Hash("spent capacity")
	j.add(t, 2, obligation.Action{Kind: obligation.Forfeit, Duty: charge, Evidence: slot})
	j.add(t, 1, obligation.Action{Kind: obligation.Repair, Duty: duty, Evidence: nex.Hash("second attempt")})
	j.add(t, 0, obligation.Action{Kind: obligation.Confirm, Duty: duty})
	j.add(t, 2, obligation.Action{Kind: obligation.Pass, Duty: duty, Evidence: nex.Hash("passed check")})
	for i := 0; i < 2; i++ {
		s := deliver(charge, 4)
		if s.Costs[creditor] != 0 || s.Charges[charge].Spent != slot || s.Duties[duty].Status != obligation.Completed ||
			s.Relations[pair].Repaired != 1 || s.Relations[pair].FalseConfirmations != 1 || s.Relations[pair].Failed != 1 {
			t.Fatal("repair lost history or repeated a consequence")
		}
	}
}

// Interleave a genuine second writer between the receiver's read and CAS.
type competingWriter struct {
	*obligation.Store
	advance func()
}

func (r competingWriter) Load() ([]obligation.Entry, string, error) {
	entries, head, err := r.Store.Load()
	r.advance()
	return entries, head, err
}

func TestConcurrentAdvanceCannotBeAcknowledged(t *testing.T) {
	j := fresh(t)
	a, b := newCall(t)
	dir := t.TempDir()
	dst, err := obligation.Open(dir, j.spec)
	check(t, err)
	peer, err := obligation.Open(dir, j.spec)
	check(t, err)
	packets, _, _ := j.send(t, a, "")
	var winner string
	raced := competingWriter{dst, func() {
		e, err := peer.Append("", j.actors[1], obligation.Action{Kind: obligation.Originate, Priority: 7, Terms: nex.Hash("local")})
		check(t, err)
		winner = e.ID()
	}}
	reject(t, b, packets, j.spec, "", j.head, raced, obligation.ErrStale)
	entries, head, err := dst.Load()
	check(t, err)
	if len(entries) != 1 || head != winner || winner == j.head {
		t.Fatal("concurrent winner replaced")
	}
}
