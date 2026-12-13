package agreement

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sync"

	"github.com/WillBeebe/nexum/v3/circuit"
)

const (
	// ChunkMagic prefixes encrypted agree packets carrying one slice of a
	// signed agreement envelope larger than SinglePacketMaxBytes.
	// Speech (`say`) never uses chunking and stays strictly <= circuit.MaxText.
	ChunkMagic = "comlink-agree-chunk-v1\n"

	chunkVersion              = 1
	SinglePacketMaxBytes      = 60 * 1024 // leaves headroom under circuit.MaxText (64 KiB)
	ChunkRawSliceBytes        = 42 * 1024 // base64(42 KiB) ~= 56 KiB + JSON header < 60 KiB
	MaxChunkedAgreementBytes  = 2 << 20   // 2 MiB hard cap per agreement envelope
	MaxChunksPerTransfer      = 52        // 52 * 42 KiB > 2 MiB
	MaxInFlightChunkTransfers = 4         // bounded RAM per live call
)

var (
	ErrEnvelopeTooLarge = errors.New("agreement: envelope exceeds 2 MiB chunked limit")
	ErrInvalidChunk     = errors.New("agreement: invalid or corrupted agree chunk")
)

type chunkFrame struct {
	Version    int    `json:"version"`
	TransferID string `json:"transfer_id"` // lowercase 64-hex SHA-256 of complete raw envelope
	Index      int    `json:"index"`
	Total      int    `json:"total"`
	Data       []byte `json:"data"`
}

// IsChunk reports whether plain starts with the comlink-agree-chunk-v1 prefix.
func IsChunk(plain []byte) bool {
	return bytes.HasPrefix(plain, []byte(ChunkMagic))
}

// SplitForWire returns 1 single-packet slice when raw <= SinglePacketMaxBytes
// (100% wire-compatible with older handsets), or content-addressed chunk frames
// each guaranteed <= circuit.MaxText when raw is in (SinglePacketMaxBytes, 2 MiB].
func SplitForWire(raw []byte) ([][]byte, error) {
	if len(raw) == 0 {
		return nil, ErrInvalidChunk
	}
	if len(raw) > MaxChunkedAgreementBytes {
		return nil, ErrEnvelopeTooLarge
	}
	if len(raw) <= SinglePacketMaxBytes {
		return [][]byte{bytes.Clone(raw)}, nil
	}
	sum := sha256.Sum256(raw)
	transferID := hex.EncodeToString(sum[:])
	total := (len(raw) + ChunkRawSliceBytes - 1) / ChunkRawSliceBytes
	if total < 2 || total > MaxChunksPerTransfer {
		return nil, ErrEnvelopeTooLarge
	}
	frames := make([][]byte, 0, total)
	for i := 0; i < total; i++ {
		start := i * ChunkRawSliceBytes
		end := start + ChunkRawSliceBytes
		if end > len(raw) {
			end = len(raw)
		}
		body, err := json.Marshal(chunkFrame{
			Version:    chunkVersion,
			TransferID: transferID,
			Index:      i,
			Total:      total,
			Data:       raw[start:end],
		})
		if err != nil {
			return nil, err
		}
		frame := make([]byte, 0, len(ChunkMagic)+len(body))
		frame = append(frame, ChunkMagic...)
		frame = append(frame, body...)
		if len(frame) > circuit.MaxText {
			return nil, ErrEnvelopeTooLarge
		}
		frames = append(frames, frame)
	}
	return frames, nil
}

type chunkTransfer struct {
	total    int
	received int
	bytes    int
	parts    [][]byte
}

// ChunkAssembler reassembles oversized signed agree envelopes strictly in
// ephemeral per-call RAM (zero disk writes, <= 2 MiB total RAM, <= 4 transfers).
// Call Clear() on call hangup/reject/closed/disconnected to zero buffered bytes.
type ChunkAssembler struct {
	mu         sync.Mutex
	transfers  map[string]*chunkTransfer
	totalBytes int
}

// NewChunkAssembler constructs an empty per-call chunk assembler.
func NewChunkAssembler() *ChunkAssembler {
	return &ChunkAssembler{transfers: make(map[string]*chunkTransfer)}
}

// Clear zeroes and releases all in-flight reassembly buffers immediately.
func (a *ChunkAssembler) Clear() {
	if a == nil {
		return
	}
	a.mu.Lock()
	for id, tr := range a.transfers {
		for _, p := range tr.parts {
			clear(p)
		}
		delete(a.transfers, id)
	}
	a.totalBytes = 0
	a.mu.Unlock()
}

// Feed ingests one comlink-agree-chunk-v1 frame. When the final chunk arrives
// and SHA-256(reassembled) == transfer_id, it returns (reassembled, true, nil).
func (a *ChunkAssembler) Feed(plain []byte) ([]byte, bool, error) {
	if a == nil || !IsChunk(plain) {
		return nil, false, ErrInvalidChunk
	}
	var f chunkFrame
	if err := json.Unmarshal(plain[len(ChunkMagic):], &f); err != nil {
		return nil, false, ErrInvalidChunk
	}
	if f.Version != chunkVersion || !isLowerHex64(f.TransferID) ||
		f.Total < 2 || f.Total > MaxChunksPerTransfer ||
		f.Index < 0 || f.Index >= f.Total ||
		len(f.Data) == 0 || len(f.Data) > ChunkRawSliceBytes {
		return nil, false, ErrInvalidChunk
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	if a.transfers == nil {
		a.transfers = make(map[string]*chunkTransfer)
	}
	tr, ok := a.transfers[f.TransferID]
	if !ok {
		if len(a.transfers) >= MaxInFlightChunkTransfers {
			return nil, false, ErrInvalidChunk
		}
		tr = &chunkTransfer{total: f.Total, parts: make([][]byte, f.Total)}
		a.transfers[f.TransferID] = tr
	} else if tr.total != f.Total {
		return nil, false, ErrInvalidChunk
	}

	if existing := tr.parts[f.Index]; existing != nil {
		if !bytes.Equal(existing, f.Data) {
			return nil, false, ErrInvalidChunk
		}
		return nil, false, nil
	}
	if a.totalBytes+len(f.Data) > MaxChunkedAgreementBytes {
		return nil, false, ErrEnvelopeTooLarge
	}
	part := bytes.Clone(f.Data)
	tr.parts[f.Index] = part
	tr.received++
	tr.bytes += len(part)
	a.totalBytes += len(part)

	if tr.received < tr.total {
		return nil, false, nil
	}

	out := make([]byte, 0, tr.bytes)
	for _, p := range tr.parts {
		out = append(out, p...)
		clear(p)
	}
	a.totalBytes -= tr.bytes
	delete(a.transfers, f.TransferID)

	sum := sha256.Sum256(out)
	if hex.EncodeToString(sum[:]) != f.TransferID {
		clear(out)
		return nil, false, ErrInvalidChunk
	}
	return out, true, nil
}

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}
