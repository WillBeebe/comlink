package media

import (
	"bytes"
	"encoding/json"
	"errors"

	"github.com/WillBeebe/nexum/v3/circuit"
	"github.com/WillBeebe/nexum/v3/nex"
)

// MaxFramesPerPacket bounds batching latency to eight 20 ms slots. Send a
// single frame for interactive calls whenever the transport can keep up.
const MaxFramesPerPacket = 8

const (
	audioMagic  = "comlink-audio-v1\n"
	maxPCMBytes = 2 * 48000 / 50
)

var errBatch = errors.New("media: invalid audio batch")

// Check the transport-independent envelope here. Only the room knows which
// track and rate to expect and retains a replay window across batches.
func verifyFrame(owner nex.Public, frame nex.SignedPacket) error {
	n := len(frame.PayloadBytes)
	if frame.Kind != nex.PacketKindAudio || frame.TotalPackets != 0 || n == 0 || n%2 != 0 || n > maxPCMBytes {
		return errBatch
	}
	if err := nex.VerifyPacket(owner, frame); err != nil {
		return err
	}
	genesis, err := nex.PacketGenesisHash(frame.StreamID, frame.Kind, frame.AuthorID)
	if err != nil || frame.PrevPacketHash != genesis {
		return errBatch
	}
	return nil
}

// SealFrames sends one speaker's signed frames as a single encrypted say
// packet on an accepted circuit. Both directions have independent sequences.
// Serialize transitions within each endpoint and retain the returned state
// on success. Errors preserve the original state.
func SealFrames(s circuit.State, key []byte, author nex.Identity, frames []nex.SignedPacket) (circuit.Packet, circuit.State, error) {
	return sealBatch(s, key, author, frames, MaxFramesPerPacket, encodeFrames)
}

func encodeFrames(frames []nex.SignedPacket) ([]byte, error) {
	// One compact JSON object per line. No chunk reassembly or buffering
	// across circuit packets, even at the maximum supported sample rate.
	var plain bytes.Buffer
	plain.WriteString(audioMagic)
	enc := json.NewEncoder(&plain)
	for _, frame := range frames {
		if err := enc.Encode(frame); err != nil {
			return nil, err
		}
	}
	return plain.Bytes(), nil
}

func sealBatch(s circuit.State, key []byte, author nex.Identity, frames []nex.SignedPacket, limit int, encode func([]nex.SignedPacket) ([]byte, error)) (circuit.Packet, circuit.State, error) {
	if len(frames) == 0 || len(frames) > limit {
		return circuit.Packet{}, s, errBatch
	}
	pub, err := author.Public()
	if err != nil || s.Phase != "accepted" {
		return circuit.Packet{}, s, circuit.ErrInvalid
	}
	id := pub.ID()
	from, to := s.Caller, s.Callee
	if id == to.Owner.ID() {
		from, to = to, from
	}
	if id != from.Owner.ID() || id == to.Owner.ID() {
		return circuit.Packet{}, s, circuit.ErrInvalid
	}

	for _, frame := range frames {
		if err := verifyFrame(pub, frame); err != nil {
			return circuit.Packet{}, s, err
		}
	}
	plain, err := encode(frames)
	if err != nil {
		return circuit.Packet{}, s, err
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

// OpenFrames authenticates an entire say packet and verifies that every frame
// is signed by its circuit sender. Pass each frame to [Mux.Publish] under that
// sender's registered source ID for room, track, format and replay checks.
// Errors return no frames and preserve the original state.
func OpenFrames(s circuit.State, key []byte, packet circuit.Packet) ([]nex.SignedPacket, circuit.State, error) {
	return openBatch(s, key, packet, decodeFrames)
}

func openBatch(s circuit.State, key []byte, packet circuit.Packet, decode func(nex.Public, []byte) ([]nex.SignedPacket, error)) ([]nex.SignedPacket, circuit.State, error) {
	if packet.Type != "say" {
		return nil, s, circuit.ErrInvalid
	}
	next, err := circuit.Apply(s, packet)
	if err != nil {
		return nil, s, err
	}
	owner := s.Caller.Owner
	if packet.From == s.Callee.Number {
		owner = s.Callee.Owner
	}
	plain, err := circuit.Unseal(key, packet, owner)
	if err != nil {
		return nil, s, err
	}
	frames, err := decode(owner, plain)
	if err != nil {
		return nil, s, err
	}
	for _, frame := range frames {
		if err := verifyFrame(owner, frame); err != nil {
			return nil, s, err
		}
	}
	return frames, next, nil
}

func decodeFrames(_ nex.Public, plain []byte) ([]nex.SignedPacket, error) {
	body, ok := bytes.CutPrefix(plain, []byte(audioMagic))
	if !ok || len(body) == 0 || body[len(body)-1] != '\n' {
		return nil, errBatch
	}
	lines := bytes.SplitN(body[:len(body)-1], []byte{'\n'}, MaxFramesPerPacket+1)
	if len(lines) > MaxFramesPerPacket {
		return nil, errBatch
	}
	frames := make([]nex.SignedPacket, len(lines))
	for i, line := range lines {
		if err := json.Unmarshal(line, &frames[i]); err != nil {
			return nil, errBatch
		}
	}
	return frames, nil
}
