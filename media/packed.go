package media

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"slices"
	"time"

	"github.com/WillBeebe/nexum/v3/circuit"
	"github.com/WillBeebe/nexum/v3/nex"
)

// MaxPackedFrames limits each batch to sixteen frames. Send one frame at a
// time when low latency matters.
const MaxPackedFrames = 16

const (
	packedMagic       = "comlink-pcm-v1\n"
	packedHeader      = len(packedMagic) + 1 + sha256.Size
	packedFrameHeader = 4 + 8 + 4 + 2 + 2 + ed25519.SignatureSize
)

// SealPackedFrames losslessly packs one signed audio stream into an encrypted
// say packet. Both endpoints must agree to the packed format in advance.
// Each frame uses independent predictor state or raw PCM if that is smaller.
func SealPackedFrames(s circuit.State, key []byte, author nex.Identity, frames []nex.SignedPacket) (circuit.Packet, circuit.State, error) {
	return sealBatch(s, key, author, frames, MaxPackedFrames, encodePacked)
}

// OpenPackedFrames restores and authenticates every original signed frame.
// As with [OpenFrames], pass the result to [Mux.Publish] for admission and
// replay checks. Failure returns no frames and leaves circuit state intact.
func OpenPackedFrames(s circuit.State, key []byte, packet circuit.Packet) ([]nex.SignedPacket, circuit.State, error) {
	return openBatch(s, key, packet, decodePacked)
}

func encodePacked(frames []nex.SignedPacket) ([]byte, error) {
	stream := frames[0].StreamID
	if len(stream) != 2*sha256.Size {
		return nil, errBatch
	}
	id, err := hex.DecodeString(stream)
	if err != nil || hex.EncodeToString(id) != stream {
		return nil, errBatch
	}
	size := packedHeader + len(frames)*packedFrameHeader
	for _, f := range frames {
		if f.StreamID != stream {
			return nil, errBatch
		}
		size += len(f.PayloadBytes)
	}
	out := make([]byte, 0, size)
	out = append(out, packedMagic...)
	out = append(out, byte(len(frames)))
	out = append(out, id...)
	var scratch [maxPCMBytes]byte
	for _, f := range frames {
		// Avoid UnixNano's limited year range. Nexum requires canonical UTC.
		stamp, err := time.Parse(time.RFC3339Nano, f.CreatedAtUTC)
		if err != nil {
			return nil, errBatch
		}
		payload := packPCM(scratch[:], f.PayloadBytes)
		out = binary.BigEndian.AppendUint32(out, uint32(f.Seq))
		out = binary.BigEndian.AppendUint64(out, uint64(stamp.Unix()))
		out = binary.BigEndian.AppendUint32(out, uint32(stamp.Nanosecond()))
		out = binary.BigEndian.AppendUint16(out, uint16(len(f.PayloadBytes)))
		out = binary.BigEndian.AppendUint16(out, uint16(len(payload)))
		out = append(out, f.Signature...)
		out = append(out, payload...)
	}
	return out, nil
}

func decodePacked(owner nex.Public, plain []byte) ([]nex.SignedPacket, error) {
	if len(plain) < packedHeader || !bytes.HasPrefix(plain, []byte(packedMagic)) {
		return nil, errBatch
	}
	n := int(plain[len(packedMagic)])
	if n == 0 || n > MaxPackedFrames {
		return nil, errBatch
	}
	stream := hex.EncodeToString(plain[len(packedMagic)+1 : packedHeader])
	author := owner.ID()
	anchor, err := nex.PacketGenesisHash(stream, nex.PacketKindAudio, author)
	if err != nil {
		return nil, err
	}
	frames := make([]nex.SignedPacket, n)
	body := plain[packedHeader:]
	for i := range frames {
		if len(body) < packedFrameHeader {
			return nil, errBatch
		}
		seq := binary.BigEndian.Uint32(body)
		sec := int64(binary.BigEndian.Uint64(body[4:]))
		ns := binary.BigEndian.Uint32(body[12:])
		raw := int(binary.BigEndian.Uint16(body[16:]))
		size := int(binary.BigEndian.Uint16(body[18:]))
		if seq >= nex.MaxPacketStreamPackets || ns >= 1e9 || raw == 0 || raw%2 != 0 || raw > maxPCMBytes ||
			size == 0 || size > raw || len(body)-packedFrameHeader < size {
			return nil, errBatch
		}
		stamp := time.Unix(sec, int64(ns)).UTC()
		if stamp.Year() < 0 || stamp.Year() > 9999 {
			return nil, errBatch
		}
		payload := body[packedFrameHeader : packedFrameHeader+size]
		pcm, err := unpackPCM(payload, raw)
		if err != nil {
			return nil, err
		}
		hash := sha256.Sum256(pcm)
		frames[i] = nex.SignedPacket{
			Version: nex.PacketVersionV1, Kind: nex.PacketKindAudio, StreamID: stream,
			Seq: uint64(seq), PrevPacketHash: anchor, AuthorID: author,
			PayloadBytes: pcm, PayloadSHA256: hex.EncodeToString(hash[:]),
			CreatedAtUTC: stamp.Format(time.RFC3339Nano),
			Signature:    slices.Clone(body[20:packedFrameHeader]),
		}
		body = body[packedFrameHeader+size:]
	}
	if len(body) != 0 {
		return nil, errBatch
	}
	return frames, nil
}
