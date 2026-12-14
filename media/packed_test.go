package media

import (
	"bytes"
	"encoding/binary"
	"math"
	"math/rand/v2"
	"reflect"
	"testing"
	"time"

	"github.com/WillBeebe/nexum/v3/circuit"
	"github.com/WillBeebe/nexum/v3/nex"
)

// Deterministic, synthetic voiced tones with a little broadband noise.
func voicedPCM(frame int) []byte {
	rng := rand.New(rand.NewPCG(11, uint64(frame)))
	pcm := make([]byte, 2*24000/50)
	for i := range len(pcm) / 2 {
		t := float64(frame*480+i) * 2 * math.Pi / 24000
		x := 8200*math.Sin(170*t) + 1600*math.Sin(760*t) + 500*math.Sin(1450*t) + 120*math.Sin(3100*t)
		binary.LittleEndian.PutUint16(pcm[2*i:], uint16(int16(x)+int16(rng.IntN(71)-35)))
	}
	return pcm
}

func TestPackedRoundTrip(t *testing.T) {
	link := newTestLink(t)
	for i, rate := range []uint32{16000, 24000, 48000} {
		speaker := link.speakers[i%2]
		speaker.track.Rate = rate
		rng := rand.New(rand.NewPCG(1, 2))
		frames := make([]nex.SignedPacket, MaxPackedFrames)
		raw := 0
		for j := range frames {
			pcm := make([]byte, rate/50*2)
			switch rate {
			case 16000:
				if j == len(frames)-1 {
					pcm = []byte{0, 128}
				}
			case 24000:
				pcm = voicedPCM(j)
			case 48000:
				for k := range pcm {
					pcm[k] = byte(rng.Uint32())
				}
			}
			// Include seconds outside UnixNano's representable range.
			now := time.Date(1200+500*j, 1, 2, 3, 4, 5, j*1234567, time.UTC)
			pkt, err := nex.SignAudioFrame(speaker.author, speaker.track, uint64(2*j), pcm, now)
			muxCheck(t, err)
			frames[j] = pkt
			raw += len(pcm)
		}
		p, sent, err := SealPackedFrames(link.accepted, link.keys[i%2], speaker.author, frames)
		muxCheck(t, err)
		got, received, err := OpenPackedFrames(link.accepted, link.keys[1-i%2], p)
		muxCheck(t, err)
		if !reflect.DeepEqual(frames, got) || !reflect.DeepEqual(sent, received) || sent.Head != link.accepted.Head {
			t.Fatalf("round trip changed signed packets or circuit state at %d Hz", rate)
		}
		if _, _, err := OpenPackedFrames(received, link.keys[1-i%2], p); err == nil {
			t.Fatal("replayed circuit packet")
		}
		if _, _, err := OpenFrames(link.accepted, link.keys[1-i%2], p); err == nil {
			t.Fatal("classic decoder accepted packed frames")
		}
		t.Logf("%d Hz: %d encrypted bytes / %d raw PCM bytes (%.1f%%)", rate, len(p.Body), raw, 100*float64(len(p.Body))/float64(raw))
		if rate == 24000 && len(p.Body)*10 > raw*7 {
			t.Fatal("synthetic voice batch exceeded 70% of PCM")
		}
		if len(p.Body) > raw+packedHeader+len(frames)*packedFrameHeader+28 || len(p.Body) > circuit.MaxText {
			t.Fatal("exceeded raw fallback bound")
		}
	}
}

func TestPackedRejectsInvalidSend(t *testing.T) {
	link := newTestLink(t)
	a, b := link.speakers[0], link.speakers[1]
	frame := a.frame(t, 0)
	bad := a.frame(t, 1)
	bad.Signature[0] ^= 1
	a.track.Track = "other"
	tooMany := make([]nex.SignedPacket, MaxPackedFrames+1)
	for i := range tooMany {
		tooMany[i] = frame
	}
	for _, frames := range [][]nex.SignedPacket{
		nil, tooMany, {frame, bad}, {frame, b.frame(t, 1)}, {frame, a.frame(t, 1)},
	} {
		p, next, err := SealPackedFrames(link.accepted, link.keys[0], a.author, frames)
		if err == nil || !reflect.DeepEqual(p, circuit.Packet{}) || !reflect.DeepEqual(next, link.accepted) {
			t.Fatal("invalid send changed state or emitted a packet")
		}
	}
}

func TestPackedRejectsMalformedWire(t *testing.T) {
	link := newTestLink(t)
	a := link.speakers[0]
	// Three silent samples leave five pad bits in the compressed payload.
	f, err := nex.SignAudioFrame(a.author, a.track, 0, make([]byte, 6), time.Unix(0, 0))
	muxCheck(t, err)
	frames := []nex.SignedPacket{f, a.frame(t, 1)}
	p, _, err := SealPackedFrames(link.accepted, link.keys[0], a.author, frames)
	muxCheck(t, err)
	wire, err := circuit.Unseal(link.keys[0], p, a.pub)
	muxCheck(t, err)
	for i := range wire {
		if _, err := decodePacked(a.pub, wire[:i]); err == nil {
			t.Fatalf("accepted prefix %d/%d", i, len(wire))
		}
	}
	reject := func(body []byte) {
		t.Helper()
		// A valid encrypted outer say must not bless a broken inner frame.
		bad := p
		muxCheck(t, circuit.Seal(link.keys[0], body, &bad, a.author))
		got, next, err := OpenPackedFrames(link.accepted, link.keys[1], bad)
		if err == nil || got != nil || !reflect.DeepEqual(next, link.accepted) {
			t.Fatal("invalid wire delivered frames or changed circuit state")
		}
	}
	reject(append(bytes.Clone(wire), 0))
	classic, err := encodeFrames(frames)
	muxCheck(t, err)
	reject(classic)
	const start = packedHeader
	const payload = start + packedFrameHeader
	for _, mutation := range []struct {
		offset int
		mask   byte
	}{
		{0, 1}, {len(packedMagic), 2}, {len(packedMagic), 128}, {start - 1, 1},
		{start, 255}, {start + 3, 1}, {start + 11, 1}, {start + 12, 255},
		{start + 16, 255}, {start + 17, 1}, {start + 18, 255}, {start + 19, 2},
		{start + 20, 1}, {payload, 0x40}, {payload + 1, 0x80},
		{payload + 2 + 20, 1}, // only the second frame's signature is damaged
	} {
		body := bytes.Clone(wire)
		body[mutation.offset] ^= mutation.mask
		reject(body)
	}
}

func TestPCMCodec(t *testing.T) {
	rng := rand.New(rand.NewPCG(3, 4))
	var scratch [maxPCMBytes]byte
	for n := 2; n <= maxPCMBytes; n += 2 {
		pcm := make([]byte, n)
		for i := range n / 2 {
			var x uint16
			switch n / 2 % 4 {
			case 0:
				x = uint16(rng.Uint32())
			case 1:
				x = uint16(i%2 + 32767) // alternating positive and negative extremes
			case 2:
				x = uint16(rng.IntN(9) - 4)
			case 3:
				x = uint16(i * i)
			}
			binary.LittleEndian.PutUint16(pcm[2*i:], x)
		}
		stored := packPCM(scratch[:], pcm)
		out, err := unpackPCM(stored, n)
		if err != nil || !bytes.Equal(pcm, out) || len(stored) > n {
			t.Fatalf("bad round trip at %d bytes: %v", n, err)
		}
		if n == maxPCMBytes && !bytes.Equal(pcm, stored) {
			t.Fatal("expected raw fallback for noise")
		}
	}
	for _, invalid := range [][]byte{
		{0, 0},        // missing unary terminator
		{15, 4, 0, 0}, // quotient overflows 16 bits
		{14, 1},       // missing low bits
		{0, 7, 0},     // trailing byte
	} {
		if _, err := unpackPCM(invalid, 6); err == nil {
			t.Fatalf("accepted invalid Rice stream %x", invalid)
		}
	}
}

func BenchmarkPackedPCM(b *testing.B) {
	pcm := voicedPCM(0)
	var scratch [maxPCMBytes]byte
	b.SetBytes(int64(len(pcm)))
	b.ReportAllocs()
	for b.Loop() {
		compressed := packPCM(scratch[:], pcm)
		got, err := unpackPCM(compressed, len(pcm))
		if err != nil || !bytes.Equal(got, pcm) {
			b.Fatal("changed PCM")
		}
	}
}

func TestPCMBitOrder(t *testing.T) {
	for _, tc := range []struct {
		pcm, encoded []byte
	}{
		// One delta of +1 followed by nine zero deltas, k=0.
		{bytes.Repeat([]byte{1, 0}, 10), []byte{0x10, 0xfc, 0x0f}},
		// Literal samples +2, -1, +2, -1, k=1.
		{bytes.Repeat([]byte{2, 0, 255, 255}, 2), []byte{0x01, 0x34, 0x0d}},
	} {
		got := packPCM(make([]byte, len(tc.pcm)), tc.pcm)
		if !bytes.Equal(got, tc.encoded) {
			t.Fatalf("encoded %x, want %x", got, tc.encoded)
		}
		pcm, err := unpackPCM(tc.encoded, len(tc.pcm))
		if err != nil || !bytes.Equal(pcm, tc.pcm) {
			t.Fatalf("decoded %x, want %x: %v", pcm, tc.pcm, err)
		}
	}
}
