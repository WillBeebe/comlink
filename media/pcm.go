package media

import (
	"encoding/binary"
	"math/bits"
	"slices"
)

const blockSamples = 32

// Fixed predictors of order 0..3. All differences wrap modulo 2^16, so
// clipping, sharp transients and full-scale sign changes are reversible.
type pcmHistory [3]int16

func (h pcmHistory) predict(order int) int16 {
	switch order {
	case 0:
		return 0
	case 1:
		return h[0]
	case 2:
		return 2*h[0] - h[1]
	default:
		return 3*(h[0]-h[1]) + h[2]
	}
}

// packPCM writes to reusable frame-sized scratch. A stored length equal to
// the original byte count always means raw PCM. State resets on every call.
func packPCM(dst, pcm []byte) []byte {
	dst = dst[:len(pcm)]
	clear(dst)
	var h pcmHistory
	used := 0
	for src := pcm; len(src) != 0; {
		n := min(blockSamples, len(src)/2)
		var codes [4][blockSamples]uint16
		var sum [4]int
		for i := range n {
			x := int16(binary.LittleEndian.Uint16(src))
			src = src[2:]
			for order := range codes {
				d := x - h.predict(order)
				// Zigzag maps 0, -1, 1, -2, ... to 0, 1, 2, 3, ...
				u := uint16(d<<1 ^ d>>15)
				codes[order][i] = u
				sum[order] += int(u)
			}
			h = pcmHistory{x, h[0], h[1]}
		}
		// Minimize mean unsigned residual. Its bit width estimates the
		// number of low bits to store literally for this Rice block.
		order := 0
		for j := 1; j < len(sum); j++ {
			if sum[j] < sum[order] {
				order = j
			}
		}
		k := max(0, bits.Len(uint(sum[order]/n))-1)
		dst[used] = byte(order<<4 | k)
		pos := (used + 1) * 8
		for _, u := range codes[order][:n] {
			// Unary quotient (zeroes then one), then k low bits, LSB first.
			pos += int(u >> k)
			end := pos + 1 + k
			if end > len(dst)*8 {
				return pcm
			}
			value := 1 | (uint32(u)&((1<<k)-1))<<1
			value <<= pos % 8
			for i := pos / 8; value != 0; i++ {
				dst[i] |= byte(value)
				value >>= 8
			}
			pos = end
		}
		used = (pos + 7) / 8
		if used >= len(dst) {
			return pcm
		}
	}
	return dst[:used]
}

// unpackPCM receives lengths already bounded by decodePacked. Consume the
// entire payload, including zero padding at every block boundary.
func unpackPCM(src []byte, raw int) ([]byte, error) {
	if len(src) == raw {
		return slices.Clone(src), nil
	}
	out := make([]byte, raw)
	var h pcmHistory
	for offset := 0; offset < raw; {
		if len(src) == 0 || src[0]>>4 > 3 {
			return nil, errBatch
		}
		order, k := int(src[0]>>4), int(src[0]&15)
		pos := 8
		n := min(blockSamples, (raw-offset)/2)
		for range n {
			start := pos
			for pos < len(src)*8 && src[pos/8]&(1<<(pos%8)) == 0 {
				pos++
			}
			q := pos - start
			if pos+1+k > len(src)*8 || q > 0xffff>>k {
				return nil, errBatch
			}
			pos++
			u := uint16(q) << k
			for j := range k {
				u |= uint16((src[pos/8]>>(pos%8))&1) << j
				pos++
			}
			d := int16(u>>1) ^ -int16(u&1)
			x := h.predict(order) + d
			binary.LittleEndian.PutUint16(out[offset:], uint16(x))
			offset += 2
			h = pcmHistory{x, h[0], h[1]}
		}
		if pos%8 != 0 && src[pos/8]>>(pos%8) != 0 {
			return nil, errBatch
		}
		src = src[(pos+7)/8:]
	}
	if len(src) != 0 {
		return nil, errBatch
	}
	return out, nil
}
