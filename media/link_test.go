package media

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/WillBeebe/nexum/v3/circuit"
	"github.com/WillBeebe/nexum/v3/nex"
)

type testLink struct {
	room              *Mux
	speakers          []muxSpeaker
	ringing, accepted circuit.State
	keys              [2][]byte
}

func newTestLink(t *testing.T) testLink {
	t.Helper()
	room, speakers := muxSetup(t, MaxFramesPerPacket, 2, "s0", "s1", "listener")
	issuer, err := circuit.NewIdentity()
	muxCheck(t, err)
	caller, err := circuit.Mint(issuer, strings.Repeat("a", 128), speakers[0].pub)
	muxCheck(t, err)
	callee, err := circuit.Mint(issuer, strings.Repeat("b", 128), speakers[1].pub)
	muxCheck(t, err)
	x, err := circuit.Ephemeral()
	muxCheck(t, err)
	y, err := circuit.Ephemeral()
	muxCheck(t, err)
	dial := circuit.Packet{
		Kind: "comlink.circuit", Type: "dial", Call: circuit.RandomID(), Epoch: circuit.RandomID(),
		From: caller.Number, To: callee.Number, Seq: 1, Key: x.PublicKey().Bytes(),
	}
	dial.Sign(speakers[0].author)
	ringing, err := circuit.Open(caller, callee, dial)
	muxCheck(t, err)
	answer := circuit.Packet{
		Kind: dial.Kind, Type: "answer", Call: dial.Call, Epoch: dial.Epoch,
		From: callee.Number, To: caller.Number, Seq: 1, Previous: ringing.Head, Key: y.PublicKey().Bytes(),
	}
	answer.Sign(speakers[1].author)
	accepted, err := circuit.Apply(ringing, answer)
	muxCheck(t, err)
	ka, err := circuit.Key(x, answer.Key, accepted)
	muxCheck(t, err)
	kb, err := circuit.Key(y, dial.Key, accepted)
	muxCheck(t, err)
	return testLink{room, speakers, ringing, accepted, [2][]byte{ka, kb}}
}

func TestFramesFullDuplex(t *testing.T) {
	link := newTestLink(t)
	// Each endpoint speaks before hearing the other's first packet.
	var sent [2][]nex.SignedPacket
	var packets [2]circuit.Packet
	var states [2]circuit.State
	var errs [2]error
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i, speaker := range link.speakers {
		for seq := range uint64(MaxFramesPerPacket) {
			sent[i] = append(sent[i], speaker.frame(t, seq))
		}
		wg.Go(func() {
			<-start
			packets[i], states[i], errs[i] = SealFrames(link.accepted, link.keys[i], speaker.author, sent[i])
		})
	}
	close(start)
	wg.Wait()
	for i, p := range packets {
		muxCheck(t, errs[i])
		if p.Type != "say" || p.Seq != 2 || p.Previous != link.accepted.Head || bytes.Contains(p.Body, []byte(audioMagic)) {
			t.Fatal("wrong envelope or unsealed payload")
		}
	}
	var received [2][]nex.SignedPacket
	for i := range states {
		wg.Go(func() {
			received[i], states[i], errs[i] = OpenFrames(states[i], link.keys[i], packets[1-i])
		})
	}
	wg.Wait()
	for i, frames := range received {
		muxCheck(t, errs[i])
		if !reflect.DeepEqual(frames, sent[1-i]) {
			t.Fatal("crossed or incomplete delivery")
		}
		source := link.speakers[1-i].id
		for _, frame := range frames {
			muxCheck(t, link.room.Publish(source, frame))
		}
		for _, listener := range []string{link.speakers[i].id, "listener"} {
			for _, expected := range frames {
				got, ok := link.room.Read(listener, source)
				if !ok || !reflect.DeepEqual(got, expected) {
					t.Fatalf("lost frame %d for %s", expected.Seq, listener)
				}
			}
		}
		if _, ok := link.room.Read(source, source); ok {
			t.Fatal("self echo")
		}
		if _, _, err := OpenFrames(states[i], link.keys[i], packets[1-i]); err == nil {
			t.Fatal("accepted repeated circuit sequence")
		}
	}
	if !reflect.DeepEqual(states[0], states[1]) || states[0].Head != link.accepted.Head {
		t.Fatal("speech changed the receipt head or diverged endpoint states")
	}

	// A fresh circuit sequence may carry stale audio. Only the pinned
	// track receiver can recognize the replay or a cross-room frame.
	a := link.speakers[0]
	a.track.Room = "another"
	p, _, err := SealFrames(states[0], link.keys[0], a.author, []nex.SignedPacket{sent[0][0], a.frame(t, 9)})
	muxCheck(t, err)
	frames, _, err := OpenFrames(states[1], link.keys[1], p)
	muxCheck(t, err)
	for _, frame := range frames {
		if err := link.room.Publish(a.id, frame); err == nil {
			t.Fatal("admitted replay or unrelated room")
		}
	}
}

func TestFramesSealBoundsAndIdentity(t *testing.T) {
	link := newTestLink(t)
	s, key := link.accepted, link.keys[0]
	a, b := link.speakers[0], link.speakers[1]
	a.track.Rate = 48000
	var batch []nex.SignedPacket
	for i := range uint64(MaxFramesPerPacket) {
		batch = append(batch, a.frame(t, i))
	}
	p, _, err := SealFrames(s, key, a.author, batch)
	muxCheck(t, err)
	if len(p.Body) >= circuit.MaxText {
		t.Fatal("48 kHz batch too large")
	}
	got, _, err := OpenFrames(s, link.keys[1], p)
	muxCheck(t, err)
	if !reflect.DeepEqual(got, batch) {
		t.Fatal("maximum size batch changed")
	}
	reject := func(state circuit.State, key []byte, id nex.Identity, frames []nex.SignedPacket) {
		t.Helper()
		packet, next, err := SealFrames(state, key, id, frames)
		if err == nil || !reflect.DeepEqual(packet, circuit.Packet{}) || !reflect.DeepEqual(next, state) {
			t.Fatal("invalid send emitted packet or advanced state")
		}
	}
	reject(link.ringing, key, a.author, batch)
	reject(s, nil, a.author, batch)
	reject(s, key, nex.Identity{}, batch)
	reject(s, key, a.author, nil)
	reject(s, key, a.author, append(batch, batch[0]))
	reject(s, key, a.author, []nex.SignedPacket{batch[0], b.frame(t, 0)})
	outsider, err := nex.NewIdentity()
	muxCheck(t, err)
	a.author = outsider
	reject(s, key, outsider, []nex.SignedPacket{a.frame(t, 0)})
}

func TestFramesRejectInvalidEnvelopeAndInnerPackets(t *testing.T) {
	link := newTestLink(t)
	s := link.accepted
	a, b := link.speakers[0], link.speakers[1]
	good := a.frame(t, 0)
	p, _, err := SealFrames(s, link.keys[0], a.author, []nex.SignedPacket{good})
	muxCheck(t, err)
	reject := func(packet circuit.Packet, key []byte) {
		t.Helper()
		frames, next, err := OpenFrames(s, key, packet)
		if err == nil || frames != nil || !reflect.DeepEqual(next, s) {
			t.Fatal("invalid receive returned frames or advanced state")
		}
	}
	reject(p, make([]byte, 32))
	bad := p
	bad.Body = bytes.Clone(p.Body)
	bad.Body[0] ^= 1
	reject(bad, link.keys[1])
	// Each outer packet below has a valid signature and encryption.
	line := func(frame nex.SignedPacket) string {
		raw, err := json.Marshal(frame)
		muxCheck(t, err)
		return string(raw) + "\n"
	}
	prefix := audioMagic + line(good)
	tampered := a.frame(t, 1)
	tampered.PayloadBytes[0] ^= 1
	work := good
	work.Kind = nex.PacketKindWork
	work, err = nex.SignPacket(a.author, work)
	muxCheck(t, err)
	for _, text := range []string{
		"ordinary speech", audioMagic, prefix + "{", prefix + "{}\n",
		audioMagic + strings.Repeat(line(good), MaxFramesPerPacket+1),
		prefix + line(b.frame(t, 1)), prefix + line(tampered), prefix + line(work),
	} {
		bad := p
		muxCheck(t, circuit.Seal(link.keys[0], []byte(text), &bad, a.author))
		reject(bad, link.keys[1])
	}
	p.Type = "agree"
	muxCheck(t, circuit.Seal(link.keys[0], []byte(prefix), &p, a.author))
	reject(p, link.keys[1])
}
