package media

import (
	"bytes"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/WillBeebe/nexum/v3/nex"
)

type muxSpeaker struct {
	id     string
	author nex.Identity
	pub    nex.Public
	track  nex.AudioTrack
}

func muxCheck(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func muxSetup(t testing.TB, depth, count int, listeners ...string) (*Mux, []muxSpeaker) {
	t.Helper()
	m, err := New("room", depth)
	muxCheck(t, err)
	for _, id := range listeners {
		muxCheck(t, m.Subscribe(id))
	}
	speakers := make([]muxSpeaker, count)
	for i := range speakers {
		author, err := nex.NewIdentity()
		muxCheck(t, err)
		pub, err := author.Public()
		muxCheck(t, err)
		id := fmt.Sprintf("s%d", i)
		track := nex.AudioTrack{Room: "room", Track: "track-" + id, Rate: 16000}
		muxCheck(t, m.Register(id, pub, track))
		speakers[i] = muxSpeaker{id, author, pub, track}
	}
	return m, speakers
}

func (s muxSpeaker) pcm(seq uint64) []byte {
	return bytes.Repeat([]byte{s.id[1], byte(seq)}, int(s.track.Rate/50))
}

func (s muxSpeaker) frame(t testing.TB, seq uint64) nex.SignedPacket {
	t.Helper()
	pkt, err := nex.SignAudioFrame(s.author, s.track, seq, s.pcm(seq), time.Now())
	muxCheck(t, err)
	return pkt
}

func TestMuxConcurrentFanout(t *testing.T) {
	const frames = 16
	listeners := []string{"a", "b", "c", "d"}
	m, speakers := muxSetup(t, frames, 4, listeners...)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for _, s := range speakers {
		muxCheck(t, m.Subscribe(s.id))
		packets := make([]nex.SignedPacket, frames)
		for i := range packets {
			packets[i] = s.frame(t, uint64(i))
		}
		wg.Go(func() {
			<-start
			for _, pkt := range packets {
				if err := m.Publish(s.id, pkt); err != nil {
					t.Errorf("publish %s: %v", s.id, err)
					return
				}
			}
		})
	}
	close(start)
	wg.Wait()
	for _, s := range speakers {
		if _, ok := m.Read(s.id, s.id); ok {
			t.Fatal("self echo")
		}
		listeners = append(listeners, s.id)
	}
	for _, id := range listeners {
		for _, s := range speakers {
			if id == s.id {
				continue
			}
			receiver, err := nex.NewAudioReceiver(s.pub, s.track)
			muxCheck(t, err)
			for seq := range uint64(frames) {
				pkt, ok := m.Read(id, s.id)
				if !ok || pkt.Seq != seq {
					t.Fatalf("%s -> %s: missing or out of order at %d", s.id, id, seq)
				}
				pcm, err := receiver.Accept(pkt)
				muxCheck(t, err)
				if !bytes.Equal(pcm, s.pcm(seq)) {
					t.Fatal("crossed audio")
				}
			}
			if _, ok := m.Read(id, s.id); ok || m.Dropped(id, s.id) != 0 {
				t.Fatal("unexpected audio or drops")
			}
		}
	}
}

func TestMuxSlowListenerDropsOnlyOldestInBusyLane(t *testing.T) {
	m, speakers := muxSetup(t, 2, 2, "fast", "slow")
	a, b := speakers[0], speakers[1]
	muxCheck(t, m.Publish(b.id, b.frame(t, 0)))
	for seq := range uint64(4) {
		muxCheck(t, m.Publish(a.id, a.frame(t, seq)))
		if pkt, ok := m.Read("fast", a.id); !ok || pkt.Seq != seq {
			t.Fatal("fast listener lost audio")
		}
	}
	if m.Dropped("slow", a.id) != 2 || m.Dropped("slow", b.id) != 0 || m.Dropped("fast", a.id) != 0 {
		t.Fatal("incorrect lane drop counts")
	}
	for _, seq := range []uint64{2, 3} {
		if pkt, ok := m.Read("slow", a.id); !ok || pkt.Seq != seq {
			t.Fatal("wrong frame evicted")
		}
	}
	if pkt, ok := m.Read("slow", b.id); !ok || pkt.Seq != 0 {
		t.Fatal("lost quiet track")
	}
}

func TestMuxAuthenticityAndOwnership(t *testing.T) {
	m, speakers := muxSetup(t, 1, 2, "a", "b")
	s := speakers[0]
	pkt := s.frame(t, 0)
	bad := s.frame(t, 0)
	bad.Signature[0] ^= 1
	wrong := s
	wrong.author = speakers[1].author
	for _, invalid := range []nex.SignedPacket{bad, wrong.frame(t, 0), speakers[1].frame(t, 0)} {
		if m.Publish(s.id, invalid) == nil {
			t.Fatal("untrusted frame accepted")
		}
	}
	if _, ok := m.Read("a", s.id); ok {
		t.Fatal("untrusted frame delivered")
	}
	muxCheck(t, m.Publish(s.id, pkt))
	if m.Publish(s.id, pkt) == nil {
		t.Fatal("duplicate accepted")
	}
	pkt.PayloadBytes[0] ^= 1
	pkt.Signature[0] ^= 1
	for _, listener := range []string{"a", "b"} {
		got, ok := m.Read(listener, s.id)
		if !ok || !bytes.Equal(got.PayloadBytes, s.pcm(0)) {
			t.Fatal("mutable or missing audio")
		}
		muxCheck(t, nex.VerifyPacket(s.pub, got))
		got.PayloadBytes[0] ^= 1
		got.Signature[0] ^= 1
	}
}

func TestMuxConnections(t *testing.T) {
	m, speakers := muxSetup(t, 1, 1, "a")
	s := speakers[0]
	other := s.track
	other.Track = "next"
	foreign := other
	foreign.Room = "elsewhere"
	if m.Subscribe("a") == nil || m.Register("b", s.pub, s.track) == nil || m.Register(s.id, s.pub, other) == nil || m.Register("b", s.pub, foreign) == nil {
		t.Fatal("duplicate listener, track, source or wrong room admitted")
	}
	muxCheck(t, m.Publish(s.id, s.frame(t, 0)))
	muxCheck(t, m.Publish(s.id, s.frame(t, 1)))
	m.Unsubscribe("a")
	muxCheck(t, m.Subscribe("a"))
	if _, ok := m.Read("a", s.id); ok || m.Dropped("a", s.id) != 0 {
		t.Fatal("listener inherited audio or drops")
	}
	old := s.frame(t, 2)
	muxCheck(t, m.Publish(s.id, old))
	m.Unregister(s.id)
	if m.Publish(s.id, old) == nil {
		t.Fatal("disconnected source accepted")
	}
	muxCheck(t, m.Register(s.id, s.pub, other))
	if _, ok := m.Read("a", s.id); ok || m.Publish(s.id, old) == nil {
		t.Fatal("track inherited stale audio")
	}
}

func TestMuxLimits(t *testing.T) {
	for _, depth := range []int{-1, 0, maxDepth + 1} {
		if _, err := New("room", depth); err == nil {
			t.Fatal("invalid depth accepted")
		}
	}
	if _, err := New("two rooms", 1); err == nil {
		t.Fatal("invalid room accepted")
	}
	m, speakers := muxSetup(t, 1, maxEndpoints)
	for _, s := range speakers {
		muxCheck(t, m.Subscribe(s.id))
	}
	extra := speakers[0]
	extra.track.Track = "extra"
	if m.Subscribe("extra") != errCapacity || m.Register("extra", extra.pub, extra.track) != errCapacity {
		t.Fatal("room limit not enforced")
	}
}

// One iteration signs and publishes four simultaneous 20 ms frames, delivers
// each to four fast listeners, and leaves a fifth listener stalled.
func BenchmarkMuxFourSpeakers(b *testing.B) {
	m, speakers := muxSetup(b, 8, 4, "a", "b", "c", "d", "slow")
	var wg sync.WaitGroup
	b.ReportAllocs()
	b.SetBytes(4 * 640)
	b.ResetTimer()
	for _, s := range speakers {
		wg.Go(func() {
			pcm := s.pcm(0)
			for seq := range uint64(b.N) {
				pkt, err := nex.SignAudioFrame(s.author, s.track, seq, pcm, time.Now())
				if err == nil {
					err = m.Publish(s.id, pkt)
				}
				if err != nil {
					b.Error(err)
					return
				}
				for _, id := range []string{"a", "b", "c", "d"} {
					if got, ok := m.Read(id, s.id); !ok || got.Seq != seq {
						b.Error("fast listener lost audio")
						return
					}
				}
			}
		})
	}
	wg.Wait()
}
