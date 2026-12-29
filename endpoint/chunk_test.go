package endpoint

import (
	"bytes"
	"testing"

	"github.com/WillBeebe/nexum/v3/circuit"
)

func TestChunkSplitAndReassembleAndTamper(t *testing.T) {
	// Small payload (<= SinglePacketMaxBytes) stays single-packet (zero chunk overhead).
	small := bytes.Repeat([]byte("a"), 1024)
	frames, err := SplitForWire(small)
	if err != nil {
		t.Fatalf("SplitForWire(small): %v", err)
	}
	if len(frames) != 1 || IsChunk(frames[0]) || !bytes.Equal(frames[0], small) {
		t.Fatalf("expected 1 unchunked frame, got %d", len(frames))
	}

	// Oversized payload (220 KiB, e.g. large V3AccordExportBundle/TaskHandoffV3) splits cleanly under circuit.MaxText.
	big := make([]byte, 220*1024)
	for i := range big {
		big[i] = byte((i*31 + 7) & 0xff)
	}
	frames, err = SplitForWire(big)
	if err != nil {
		t.Fatalf("SplitForWire(220KiB): %v", err)
	}
	if len(frames) < 5 {
		t.Fatalf("expected >=5 chunks for 220KiB, got %d", len(frames))
	}
	for i, f := range frames {
		if !IsChunk(f) || len(f) > circuit.MaxText {
			t.Fatalf("chunk %d invalid or exceeds MaxText (%d > %d)", i, len(f), circuit.MaxText)
		}
	}

	// Feed out-of-order + duplicate chunk; reassembly must match byte-for-byte.
	asm := NewChunkAssembler()
	for i := len(frames) - 1; i >= 1; i-- {
		got, done, err := asm.Feed(frames[i])
		if err != nil || done || got != nil {
			t.Fatalf("intermediate chunk %d got done=%v err=%v", i, done, err)
		}
	}
	// Duplicate chunk is idempotent.
	if _, done, err := asm.Feed(frames[1]); err != nil || done {
		t.Fatalf("duplicate chunk failed: done=%v err=%v", done, err)
	}
	got, done, err := asm.Feed(frames[0])
	if err != nil || !done || !bytes.Equal(got, big) {
		t.Fatalf("final reassembly failed: done=%v len=%d err=%v", done, len(got), err)
	}

	// Tampering with one byte inside a chunk must fail SHA-256 verification on final frame.
	tampered := bytes.Clone(frames[0])
	idx := bytes.Index(tampered, []byte(`"data":"`))
	if idx < 0 {
		t.Fatal("missing data field in chunk")
	}
	pos := idx + len(`"data":"`) + 4
	if tampered[pos] == 'A' {
		tampered[pos] = 'B'
	} else {
		tampered[pos] = 'A'
	}
	asm2 := NewChunkAssembler()
	for i := 1; i < len(frames); i++ {
		if _, _, err := asm2.Feed(frames[i]); err != nil {
			t.Fatalf("feed %d: %v", i, err)
		}
	}
	if _, done, err := asm2.Feed(tampered); err == nil || done {
		t.Fatalf("tampered chunk unexpectedly succeeded: done=%v err=%v", done, err)
	}

	// Clear wipes partial state.
	asm3 := NewChunkAssembler()
	if _, _, err := asm3.Feed(frames[0]); err != nil {
		t.Fatal(err)
	}
	asm3.Clear()
	if len(asm3.transfers) != 0 || asm3.totalBytes != 0 {
		t.Fatalf("Clear did not release partial transfers")
	}

	// Payload > 2 MiB fails closed.
	huge := make([]byte, MaxChunkedAgreementBytes+1)
	if _, err := SplitForWire(huge); err == nil {
		t.Fatal("expected >2MiB envelope to fail")
	}
}
