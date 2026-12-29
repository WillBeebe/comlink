package endpoint

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/WillBeebe/comlink/delivery"
	"github.com/WillBeebe/nexum/v3/circuit"
	"github.com/WillBeebe/nexum/v3/nex"
)

func deterministicPayload(prefix string, size int) []byte {
	buf := make([]byte, size)
	n := copy(buf, prefix)
	// Include NUL, 0xfe, 0xff, and arbitrary invalid UTF-8 sequences.
	for i := n; i < size; i++ {
		buf[i] = byte((i*131 + (i >> 3) + 0xff) & 0xff)
	}
	return buf
}

type dcLink struct {
	t      *testing.T
	rig    *receiveRig
	caller *Phone
	callee *Phone
	callID string

	evMu         sync.Mutex
	callerEvents []Event
	calleeEvents []Event

	c2sMu sync.Mutex
	s2cMu sync.Mutex

	wireMu        sync.Mutex
	c2sRaw        [][]byte
	s2cRaw        [][]byte
	holdCredits   bool
	heldCredits   [][]byte
	creditSignal  chan struct{}
	c2sHook       func(raw []byte) (deliver [][]byte, drop bool)
	s2cHook       func(raw []byte) (deliver [][]byte, drop bool)
	c2sFrameCount int
	c2sSignal     chan struct{}
}

func newDCLink(t *testing.T, opts DataChannelOptions) *dcLink {
	t.Helper()
	rig := newReceiveRig(t)
	acceptCall(t, rig)
	l := &dcLink{
		t:            t,
		rig:          rig,
		caller:       rig.caller,
		callee:       rig.callee,
		callID:       rig.state.ID,
		creditSignal: make(chan struct{}, 64),
		c2sSignal:    make(chan struct{}, 64),
	}
	l.caller.dataChannelOpts = opts.WithDefaults()
	l.callee.dataChannelOpts = opts.WithDefaults()
	l.caller.notify = func(ev Event) {
		l.evMu.Lock()
		l.callerEvents = append(l.callerEvents, ev)
		l.evMu.Unlock()
	}
	l.callee.notify = func(ev Event) {
		l.evMu.Lock()
		l.calleeEvents = append(l.calleeEvents, ev)
		l.evMu.Unlock()
	}
	recordC2S := func(raw []byte) {
		l.wireMu.Lock()
		l.c2sRaw = append(l.c2sRaw, bytes.Clone(raw))
		l.c2sFrameCount++
		l.wireMu.Unlock()
		select {
		case l.c2sSignal <- struct{}{}:
		default:
		}
	}
	recordS2C := func(raw []byte) {
		l.wireMu.Lock()
		l.s2cRaw = append(l.s2cRaw, bytes.Clone(raw))
		l.wireMu.Unlock()
	}
	l.caller.SetPacketSubmitForTest(func(ctx context.Context, call, action, text string) (delivery.Envelope, error) {
		if err := ctx.Err(); err != nil {
			env := delivery.Local(delivery.NotSubmitted, call, 0, err)
			return env, delivery.Wrap(env, err)
		}
		raw := []byte(text)
		l.wireMu.Lock()
		hook := l.c2sHook
		l.wireMu.Unlock()
		if hook != nil {
			out, drop := hook(raw)
			if drop {
				recordC2S(raw)
				return delivery.Local(delivery.SwitchAccepted, call, 0, nil), nil
			}
			for _, f := range out {
				if err := l.sealAndDeliver(&l.c2sMu, l.caller, l.callee, call, action, f); err != nil {
					env := delivery.Local(delivery.NotSubmitted, call, 0, err)
					return env, delivery.Wrap(env, err)
				}
			}
			recordC2S(raw)
			return delivery.Local(delivery.SwitchAccepted, call, 0, nil), nil
		}
		if err := l.sealAndDeliver(&l.c2sMu, l.caller, l.callee, call, action, raw); err != nil {
			env := delivery.Local(delivery.NotSubmitted, call, 0, err)
			return env, delivery.Wrap(env, err)
		}
		recordC2S(raw)
		return delivery.Local(delivery.SwitchAccepted, call, 0, nil), nil
	})
	l.callee.SetPacketSubmitForTest(func(ctx context.Context, call, action, text string) (delivery.Envelope, error) {
		if err := ctx.Err(); err != nil {
			env := delivery.Local(delivery.NotSubmitted, call, 0, err)
			return env, delivery.Wrap(env, err)
		}
		raw := []byte(text)
		l.wireMu.Lock()
		hold := l.holdCredits && IsDataChannelV2Frame(raw) && len(raw) > 5 && DataFrameKind(raw[5]) == DataFrameCredit
		hook := l.s2cHook
		if hold {
			l.s2cRaw = append(l.s2cRaw, bytes.Clone(raw))
			l.heldCredits = append(l.heldCredits, bytes.Clone(raw))
		}
		l.wireMu.Unlock()
		if hold {
			select {
			case l.creditSignal <- struct{}{}:
			default:
			}
			return delivery.Local(delivery.SwitchAccepted, call, 0, nil), nil
		}
		if hook != nil {
			out, drop := hook(raw)
			if drop {
				recordS2C(raw)
				return delivery.Local(delivery.SwitchAccepted, call, 0, nil), nil
			}
			for _, f := range out {
				if err := l.sealAndDeliver(&l.s2cMu, l.callee, l.caller, call, action, f); err != nil {
					env := delivery.Local(delivery.NotSubmitted, call, 0, err)
					return env, delivery.Wrap(env, err)
				}
			}
			recordS2C(raw)
			return delivery.Local(delivery.SwitchAccepted, call, 0, nil), nil
		}
		if err := l.sealAndDeliver(&l.s2cMu, l.callee, l.caller, call, action, raw); err != nil {
			env := delivery.Local(delivery.NotSubmitted, call, 0, err)
			return env, delivery.Wrap(env, err)
		}
		recordS2C(raw)
		return delivery.Local(delivery.SwitchAccepted, call, 0, nil), nil
	})
	t.Cleanup(func() {
		l.caller.Close()
		l.callee.Close()
	})
	return l
}

func (l *dcLink) sealAndDeliver(dirMu *sync.Mutex, from, to *Phone, call, action string, plain []byte) error {
	dirMu.Lock()
	defer dirMu.Unlock()
	from.mu.Lock()
	c := from.calls[call]
	if c == nil || len(c.Key) == 0 {
		from.mu.Unlock()
		return errors.New("closed or unknown circuit")
	}
	toNum := c.State.Callee.Number
	if toNum == from.Config.Credential.Number {
		toNum = c.State.Caller.Number
	}
	pkt := circuit.Packet{
		Kind:     "comlink.circuit",
		Call:     call,
		Epoch:    c.State.Dial.Epoch,
		From:     from.Config.Credential.Number,
		To:       toNum,
		Type:     action,
		Seq:      c.State.Sequences[from.Config.Credential.Number] + 1,
		Previous: c.State.Head,
	}
	if err := circuit.Seal(c.Key, plain, &pkt, from.Config.Identity); err != nil {
		from.mu.Unlock()
		return err
	}
	next, err := circuit.Apply(c.State, pkt)
	if err != nil {
		from.mu.Unlock()
		return err
	}
	c.State = next
	from.mu.Unlock()

	to.receive(Event{Type: action, Call: call, Packet: pkt})
	return nil
}

func (l *dcLink) sendSignedControl(dirMu *sync.Mutex, from, to *Phone, action string) {
	l.t.Helper()
	dirMu.Lock()
	defer dirMu.Unlock()
	from.mu.Lock()
	c := from.calls[l.callID]
	if c == nil {
		from.mu.Unlock()
		l.t.Fatalf("missing call %q on sender", l.callID)
	}
	toNum := c.State.Callee.Number
	if toNum == from.Config.Credential.Number {
		toNum = c.State.Caller.Number
	}
	pkt := circuit.Packet{
		Kind:     "comlink.circuit",
		Call:     l.callID,
		Epoch:    c.State.Dial.Epoch,
		From:     from.Config.Credential.Number,
		To:       toNum,
		Type:     action,
		Seq:      c.State.Sequences[from.Config.Credential.Number] + 1,
		Previous: c.State.Head,
	}
	pkt.Sign(from.Config.Identity)
	next, err := circuit.Apply(c.State, pkt)
	if err != nil {
		from.mu.Unlock()
		l.t.Fatal(err)
	}
	c.State = next
	from.mu.Unlock()
	to.receive(Event{Type: action, Call: l.callID, Packet: pkt})
}

func (l *dcLink) setHoldCredits(hold bool) {
	l.wireMu.Lock()
	l.holdCredits = hold
	l.wireMu.Unlock()
}

func (l *dcLink) releaseCredits() {
	l.wireMu.Lock()
	l.holdCredits = false
	held := l.heldCredits
	l.heldCredits = nil
	l.wireMu.Unlock()
	for _, f := range held {
		_ = l.sealAndDeliver(&l.s2cMu, l.callee, l.caller, l.callID, "agree", f)
	}
}

func (l *dcLink) waitC2SFrames(n int, timeout time.Duration) {
	l.t.Helper()
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	for {
		l.wireMu.Lock()
		got := l.c2sFrameCount
		l.wireMu.Unlock()
		if got >= n {
			return
		}
		select {
		case <-l.c2sSignal:
		case <-deadline.C:
			l.t.Fatalf("timed out waiting for %d c2s frames (got %d)", n, got)
		}
	}
}

func (l *dcLink) waitForAbort(fromCaller bool, code DataChannelAbortCode, timeout time.Duration) DataFrame {
	l.t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		l.wireMu.Lock()
		list := l.s2cRaw
		if fromCaller {
			list = l.c2sRaw
		}
		for _, raw := range list {
			if f, err := DecodeDataFrame(raw); err == nil && f.Kind == DataFrameAbort && f.AbortCode == code {
				l.wireMu.Unlock()
				return f
			}
		}
		l.wireMu.Unlock()
		time.Sleep(5 * time.Millisecond)
	}
	l.t.Fatalf("timed out waiting for ABORT code=%d (fromCaller=%v)", code, fromCaller)
	return DataFrame{}
}

func (l *dcLink) calleeInFlight() int {
	l.callee.mu.Lock()
	c := l.callee.calls[l.callID]
	var dc *callDataChannel
	if c != nil {
		dc = c.dc
	}
	l.callee.mu.Unlock()
	if dc == nil {
		return 0
	}
	return dc.reassembler.InFlightBytes()
}

func TestDataChannelV2ConstantsAndDefaults(t *testing.T) {
	if CapabilityDataChannelV2 != "comlink/data-channel-v2" {
		t.Fatalf("CapabilityDataChannelV2 = %q", CapabilityDataChannelV2)
	}
	if DataChannelV2Magic != "CLKD\x02" {
		t.Fatalf("DataChannelV2Magic = %q", DataChannelV2Magic)
	}
	if DataChannelV2DataHeaderBytes+DataChannelV2MaxPayloadBytes != circuit.MaxText {
		t.Fatalf("header(%d)+maxPayload(%d) != circuit.MaxText(%d)", DataChannelV2DataHeaderBytes, DataChannelV2MaxPayloadBytes, circuit.MaxText)
	}
	if circuit.MaxText != 65536 {
		t.Fatalf("unexpected circuit.MaxText = %d", circuit.MaxText)
	}
	co := ConnectOptions{}
	defs := co.DataChannel.WithDefaults()
	if defs.MaxMessageBytes != 32<<20 || defs.MaxInFlightBytes != 128<<20 ||
		defs.MaxConcurrentTransfers != 16 || defs.InitialCreditFrames != 64 ||
		defs.CreditBatchFrames != 16 || defs.MaxFramePayloadBytes != DataChannelV2MaxPayloadBytes {
		t.Fatalf("unexpected defaults: %+v", defs)
	}
	clamped := (DataChannelOptions{
		InitialCreditFrames:  3,
		CreditBatchFrames:    99,
		MaxFramePayloadBytes: circuit.MaxText + 100,
	}).WithDefaults()
	if clamped.CreditBatchFrames != 3 || clamped.MaxFramePayloadBytes != DataChannelV2MaxPayloadBytes {
		t.Fatalf("unexpected clamped opts: %+v", clamped)
	}
	tiny := (DataChannelOptions{InitialCreditFrames: 2}).WithDefaults()
	if tiny.CreditBatchFrames != 1 {
		t.Fatalf("tiny CreditBatchFrames = %d, want 1", tiny.CreditBatchFrames)
	}
}

func TestDataChannelV2CodecRoundTripAndValidation(t *testing.T) {
	tid := NewDataChannelTransferID()
	payload := deterministicPayload("", DataChannelV2MaxPayloadBytes)
	sum := sha256.Sum256(payload)

	enc, err := EncodeDataFrame(DataFrame{
		TransferID: tid,
		SHA256:     sum,
		Seq:        0,
		Total:      1,
		TotalBytes: uint64(len(payload)),
		Payload:    payload,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(enc) != circuit.MaxText {
		t.Fatalf("encoded max DATA frame len = %d, want %d", len(enc), circuit.MaxText)
	}
	if !IsDataChannelV2Frame(enc) {
		t.Fatal("IsDataChannelV2Frame returned false")
	}
	dec, err := DecodeDataFrame(enc)
	if err != nil {
		t.Fatal(err)
	}
	if dec.Kind != DataFrameData || dec.TransferID != tid || dec.SHA256 != sum ||
		dec.Seq != 0 || dec.Total != 1 || dec.TotalBytes != uint64(len(payload)) ||
		!bytes.Equal(dec.Payload, payload) {
		t.Fatalf("decoded DATA mismatch: %+v", dec)
	}

	cred, err := EncodeCreditFrame(42)
	if err != nil || len(cred) != DataChannelV2CreditFrameBytes {
		t.Fatalf("EncodeCreditFrame err=%v len=%d", err, len(cred))
	}
	decCred, err := DecodeDataFrame(cred)
	if err != nil || decCred.Kind != DataFrameCredit || decCred.Credits != 42 {
		t.Fatalf("DecodeDataFrame credit err=%v got=%+v", err, decCred)
	}

	longReason := "err:\x00\x01\x7f" + strings.Repeat("x", MaxDataChannelAbortReasonBytes+50)
	ab, err := EncodeAbortFrame(tid, AbortBudgetExceeded, longReason)
	if err != nil {
		t.Fatal(err)
	}
	decAb, err := DecodeDataFrame(ab)
	if err != nil || decAb.Kind != DataFrameAbort || decAb.TransferID != tid ||
		decAb.AbortCode != AbortBudgetExceeded || len(decAb.Reason) != MaxDataChannelAbortReasonBytes ||
		strings.ContainsAny(decAb.Reason, "\x00\x01\x7f") {
		t.Fatalf("DecodeDataFrame abort err=%v got=%+v", err, decAb)
	}

	// Invalid encode calls.
	badEncodes := []DataFrame{
		{Kind: DataFrameCredit, Total: 1, TotalBytes: 1, Payload: []byte("a")},
		{Total: 0, TotalBytes: 1, Payload: []byte("a")},
		{Seq: 1, Total: 1, TotalBytes: 1, Payload: []byte("a")},
		{Total: 1, TotalBytes: 0, Payload: []byte("a")},
		{Total: 1, TotalBytes: 1, Payload: nil},
		{Total: 1, TotalBytes: uint64(DataChannelV2MaxPayloadBytes + 1), Payload: make([]byte, DataChannelV2MaxPayloadBytes+1)},
		{Total: 1, TotalBytes: 2, Payload: []byte("abc")},
		{Total: 5, TotalBytes: 3, Payload: []byte("a")},
	}
	for i, bf := range badEncodes {
		if _, err := EncodeDataFrame(bf); !errors.Is(err, ErrInvalidDataFrame) {
			t.Fatalf("badEncodes[%d]: err=%v, want ErrInvalidDataFrame", i, err)
		}
	}
	if _, err := EncodeCreditFrame(0); !errors.Is(err, ErrInvalidDataFrame) {
		t.Fatalf("EncodeCreditFrame(0) err=%v", err)
	}
	if _, err := EncodeAbortFrame(tid, 0, "x"); !errors.Is(err, ErrInvalidDataFrame) {
		t.Fatalf("EncodeAbortFrame(0) err=%v", err)
	}

	// Invalid decode frames.
	withFlags := bytes.Clone(cred)
	withFlags[6] = 1
	withReserved := bytes.Clone(cred)
	withReserved[7] = 1
	zeroCred := bytes.Clone(cred)
	binary.BigEndian.PutUint32(zeroCred[8:12], 0)
	longCred := append(bytes.Clone(cred), 0)
	badKind := bytes.Clone(cred)
	badKind[5] = 99
	emptyData := bytes.Clone(enc[:DataChannelV2DataHeaderBytes])
	hugeTotal := bytes.Clone(enc[:DataChannelV2DataHeaderBytes+1])
	binary.BigEndian.PutUint32(hugeTotal[60:64], 100)
	binary.BigEndian.PutUint64(hugeTotal[64:72], 10)
	badAbortCode := bytes.Clone(ab[:dataChannelAbortMinBytes])
	badAbortCode[24] = 0
	badAbortLen := bytes.Clone(ab[:dataChannelAbortMinBytes])
	binary.BigEndian.PutUint16(badAbortLen[25:27], 5)
	badAbortTooLong := make([]byte, dataChannelAbortMinBytes+MaxDataChannelAbortReasonBytes+1)
	copy(badAbortTooLong[:5], DataChannelV2Magic)
	badAbortTooLong[5] = byte(DataFrameAbort)
	badAbortTooLong[24] = byte(AbortInvalidFrame)
	binary.BigEndian.PutUint16(badAbortTooLong[25:27], MaxDataChannelAbortReasonBytes+1)
	oversized := append(bytes.Clone(enc), 0)

	for i, raw := range [][]byte{
		nil,
		[]byte("CLKD\x01\x01\x00\x00"),
		[]byte("CLKD\x02\x01\x00"),
		withFlags,
		withReserved,
		zeroCred,
		longCred,
		badKind,
		emptyData,
		hugeTotal,
		badAbortCode,
		badAbortLen,
		badAbortTooLong,
		oversized,
	} {
		if _, err := DecodeDataFrame(raw); !errors.Is(err, ErrInvalidDataFrame) {
			t.Fatalf("badDecode[%d]: err=%v, want ErrInvalidDataFrame", i, err)
		}
	}

	if _, err := SplitDataChannelV2(tid, nil, DataChannelOptions{}); !errors.Is(err, ErrInvalidDataFrame) {
		t.Fatalf("Split empty err=%v", err)
	}
	if _, err := SplitDataChannelV2(tid, []byte("abcd"), DataChannelOptions{MaxMessageBytes: 3}); !errors.Is(err, ErrDataMessageTooLarge) {
		t.Fatalf("Split oversized err=%v", err)
	}
}

func TestDataChannelReassemblerBoundsAndIntegrity(t *testing.T) {
	opts := DataChannelOptions{
		MaxMessageBytes:        4096,
		MaxInFlightBytes:       3072,
		MaxConcurrentTransfers: 2,
		InitialCreditFrames:    4,
		CreditBatchFrames:      1,
		MaxFramePayloadBytes:   1024,
	}
	r := NewDataChannelReassembler(opts)

	// Out-of-order + identical duplicate ignored.
	tid := NewDataChannelTransferID()
	msg := deterministicPayload("hdr:", 2500)
	frames, err := SplitDataChannelV2(tid, msg, opts)
	if err != nil || len(frames) != 3 {
		t.Fatalf("Split err=%v len=%d", err, len(frames))
	}
	var decoded []DataFrame
	for _, raw := range frames {
		f, err := DecodeDataFrame(raw)
		if err != nil {
			t.Fatal(err)
		}
		decoded = append(decoded, f)
	}
	res, err := r.Feed(decoded[2])
	if err != nil || res.Complete {
		t.Fatalf("feed[2] err=%v complete=%v", err, res.Complete)
	}
	res, err = r.Feed(decoded[2]) // identical duplicate
	if err != nil || res.Complete {
		t.Fatalf("feed[2] dup err=%v complete=%v", err, res.Complete)
	}
	res, err = r.Feed(decoded[0])
	if err != nil || res.Complete {
		t.Fatalf("feed[0] err=%v complete=%v", err, res.Complete)
	}
	res, err = r.Feed(decoded[1])
	if err != nil || !res.Complete || !bytes.Equal(res.Message, msg) {
		t.Fatalf("feed[1] err=%v complete=%v match=%v", err, res.Complete, bytes.Equal(res.Message, msg))
	}
	if r.InFlightBytes() != 0 {
		t.Fatalf("InFlightBytes = %d, want 0", r.InFlightBytes())
	}

	// Conflicting duplicate rejected.
	tidDup := NewDataChannelTransferID()
	f0 := decoded[0]
	f0.TransferID = tidDup
	if _, err := r.Feed(f0); err != nil {
		t.Fatal(err)
	}
	f0Bad := f0
	f0Bad.Payload = bytes.Clone(f0.Payload)
	f0Bad.Payload[0] ^= 0xff
	res, err = r.Feed(f0Bad)
	if !errors.Is(err, ErrInvalidDataFrame) || res.Abort == nil || res.Abort.Code != AbortInvalidFrame || r.InFlightBytes() != 0 {
		t.Fatalf("conflicting dup: err=%v abort=%+v inFlight=%d", err, res.Abort, r.InFlightBytes())
	}
	// Stale frame for recently aborted transfer returns ErrDataChannelAborted without emitting another ABORT.
	f1Stale := decoded[1]
	f1Stale.TransferID = tidDup
	res, err = r.Feed(f1Stale)
	if !errors.Is(err, ErrDataChannelAborted) || res.Abort != nil {
		t.Fatalf("stale frame: err=%v abort=%+v", err, res.Abort)
	}

	// Conflicting metadata rejected.
	tidMeta := NewDataChannelTransferID()
	f0.TransferID = tidMeta
	if _, err := r.Feed(f0); err != nil {
		t.Fatal(err)
	}
	f1Meta := decoded[1]
	f1Meta.TransferID = tidMeta
	f1Meta.TotalBytes--
	res, err = r.Feed(f1Meta)
	if !errors.Is(err, ErrInvalidDataFrame) || res.Abort == nil || r.InFlightBytes() != 0 {
		t.Fatalf("conflicting meta: err=%v abort=%+v inFlight=%d", err, res.Abort, r.InFlightBytes())
	}

	// Corrupted SHA-256 rejected and buffer cleared.
	tidBadHash := NewDataChannelTransferID()
	badHash := sha256.Sum256([]byte("wrong"))
	res, err = r.Feed(DataFrame{
		Kind: DataFrameData, TransferID: tidBadHash, SHA256: badHash,
		Seq: 0, Total: 1, TotalBytes: 5, Payload: []byte("hello"),
	})
	if !errors.Is(err, ErrDataDigestMismatch) || res.Abort == nil || res.Abort.Code != AbortDigestMismatch || res.Message != nil || r.InFlightBytes() != 0 {
		t.Fatalf("bad hash: err=%v abort=%+v msg=%v inFlight=%d", err, res.Abort, res.Message, r.InFlightBytes())
	}

	// Oversized message rejected without buffering.
	tidBig := NewDataChannelTransferID()
	res, err = r.Feed(DataFrame{
		Kind: DataFrameData, TransferID: tidBig, Seq: 0, Total: 5,
		TotalBytes: uint64(opts.MaxMessageBytes + 1), Payload: make([]byte, 1024),
	})
	if !errors.Is(err, ErrDataMessageTooLarge) || res.Abort == nil || res.Abort.Code != AbortMessageTooLarge || r.InFlightBytes() != 0 {
		t.Fatalf("oversized: err=%v abort=%+v inFlight=%d", err, res.Abort, r.InFlightBytes())
	}

	// Huge Total > TotalBytes rejected without allocating.
	res, err = r.Feed(DataFrame{
		Kind: DataFrameData, TransferID: NewDataChannelTransferID(), Seq: 0, Total: math.MaxUint32,
		TotalBytes: 100, Payload: []byte("x"),
	})
	if !errors.Is(err, ErrInvalidDataFrame) || r.InFlightBytes() != 0 {
		t.Fatalf("huge total: err=%v inFlight=%d", err, r.InFlightBytes())
	}

	// MaxConcurrentTransfers exceeded.
	t1, t2, t3 := NewDataChannelTransferID(), NewDataChannelTransferID(), NewDataChannelTransferID()
	for _, id := range [][16]byte{t1, t2} {
		if _, err := r.Feed(DataFrame{Kind: DataFrameData, TransferID: id, Seq: 0, Total: 2, TotalBytes: 100, Payload: make([]byte, 50)}); err != nil {
			t.Fatal(err)
		}
	}
	res, err = r.Feed(DataFrame{Kind: DataFrameData, TransferID: t3, Seq: 0, Total: 2, TotalBytes: 100, Payload: make([]byte, 50)})
	if !errors.Is(err, ErrDataTooManyTransfers) || res.Abort == nil || res.Abort.Code != AbortTooManyTransfers {
		t.Fatalf("too many transfers: err=%v abort=%+v", err, res.Abort)
	}

	// Clear zeroes partial buffers and rejects subsequent Feed.
	r.mu.Lock()
	bufAlias := r.transfers[t1].parts[0]
	bufAlias[0] = 0xab
	r.mu.Unlock()
	r.Clear()
	if bufAlias[0] != 0 || r.InFlightBytes() != 0 {
		t.Fatalf("Clear did not zero buffer or reset InFlightBytes (byte=0x%02x inFlight=%d)", bufAlias[0], r.InFlightBytes())
	}
	if _, err := r.Feed(decoded[0]); !errors.Is(err, ErrDataChannelClosed) {
		t.Fatalf("Feed after Clear err=%v", err)
	}
}

func TestDataChannelReassemblerBudgetAbortAndDeadlockBreak(t *testing.T) {
	// Abort frees memory and refunds withheld credit.
	r := NewDataChannelReassembler(DataChannelOptions{
		MaxMessageBytes:        4096,
		MaxInFlightBytes:       3072,
		MaxConcurrentTransfers: 4,
		InitialCreditFrames:    2,
		CreditBatchFrames:      1,
		MaxFramePayloadBytes:   1024,
	})
	t1, t2 := NewDataChannelTransferID(), NewDataChannelTransferID()
	res1, err := r.Feed(DataFrame{Kind: DataFrameData, TransferID: t1, Seq: 0, Total: 2, TotalBytes: 2048, Payload: make([]byte, 1024)})
	if err != nil || res1.CreditGrant != 1 {
		t.Fatalf("t1 feed: err=%v grant=%d", err, res1.CreditGrant)
	}
	res2, err := r.Feed(DataFrame{Kind: DataFrameData, TransferID: t2, Seq: 0, Total: 2, TotalBytes: 2048, Payload: make([]byte, 1024)})
	if err != nil || res2.CreditGrant != 0 {
		t.Fatalf("t2 feed: err=%v grant=%d", err, res2.CreditGrant)
	}
	if grant := r.Abort(t1); grant != 1 || r.InFlightBytes() != 1024 {
		t.Fatalf("Abort(t1): grant=%d inFlight=%d", grant, r.InFlightBytes())
	}

	// Shared-window saturation breaks wedge cleanly via probe credit + AbortBudgetExceeded.
	r2 := NewDataChannelReassembler(DataChannelOptions{
		MaxMessageBytes:        2048,
		MaxInFlightBytes:       2048,
		MaxConcurrentTransfers: 4,
		InitialCreditFrames:    2,
		CreditBatchFrames:      1,
		MaxFramePayloadBytes:   1024,
	})
	a, b := NewDataChannelTransferID(), NewDataChannelTransferID()
	bPayload := make([]byte, 2048)
	bPayload[2047] = 7
	bSum := sha256.Sum256(bPayload)
	if _, err := r2.Feed(DataFrame{Kind: DataFrameData, TransferID: a, Seq: 0, Total: 2, TotalBytes: 2048, Payload: make([]byte, 1024)}); err != nil {
		t.Fatal(err)
	}
	resB0, err := r2.Feed(DataFrame{Kind: DataFrameData, TransferID: b, SHA256: bSum, Seq: 0, Total: 2, TotalBytes: 2048, Payload: bPayload[:1024]})
	if err != nil || resB0.CreditGrant != 1 {
		t.Fatalf("saturated b[0]: err=%v grant=%d", err, resB0.CreditGrant)
	}
	resA1, err := r2.Feed(DataFrame{Kind: DataFrameData, TransferID: a, Seq: 1, Total: 2, TotalBytes: 2048, Payload: make([]byte, 1024)})
	if !errors.Is(err, ErrDataBudgetExceeded) || resA1.Abort == nil || resA1.Abort.Code != AbortBudgetExceeded || r2.InFlightBytes() != 1024 {
		t.Fatalf("overflow a[1]: err=%v abort=%+v inFlight=%d", err, resA1.Abort, r2.InFlightBytes())
	}
	resB1, err := r2.Feed(DataFrame{Kind: DataFrameData, TransferID: b, SHA256: bSum, Seq: 1, Total: 2, TotalBytes: 2048, Payload: bPayload[1024:]})
	if err != nil || !resB1.Complete || !bytes.Equal(resB1.Message, bPayload) || r2.InFlightBytes() != 0 {
		t.Fatalf("complete b[1]: err=%v complete=%v inFlight=%d", err, resB1.Complete, r2.InFlightBytes())
	}

	// Unsolicited frames beyond outstanding window must not inflate withheld credits.
	r3 := NewDataChannelReassembler(DataChannelOptions{
		MaxMessageBytes:      1024,
		MaxInFlightBytes:     4096,
		InitialCreditFrames:  1,
		CreditBatchFrames:    1,
		MaxFramePayloadBytes: 1024,
	})
	for i := 0; i < 10; i++ {
		_, _ = r3.Feed(DataFrame{Kind: DataFrameData, TransferID: NewDataChannelTransferID(), Seq: 0, Total: 2, TotalBytes: 2, Payload: []byte("x")})
	}
	r3.mu.Lock()
	totalCredits := r3.outstanding + r3.withheld
	r3.mu.Unlock()
	if totalCredits != 1 {
		t.Fatalf("outstanding+withheld = %d, want 1", totalCredits)
	}
}

func TestDataChannelSenderNilAndOverflow(t *testing.T) {
	var nilSender *DataChannelSender
	tid := NewDataChannelTransferID()
	if nilSender.Credits() != 0 {
		t.Fatal("nil sender credits != 0")
	}
	nilSender.GrantCredit(1)
	nilSender.AbortTransfer(&DataChannelAbortError{TransferID: tid, Code: AbortCanceled})
	nilSender.UnregisterTransfer(tid)
	nilSender.Close()
	if !errors.Is(nilSender.RegisterTransfer(tid), ErrDataChannelClosed) {
		t.Fatal("nil RegisterTransfer")
	}
	if !errors.Is(nilSender.AcquireCredit(context.Background(), tid), ErrDataChannelClosed) {
		t.Fatal("nil AcquireCredit")
	}
	if !errors.Is(nilSender.Send(context.Background(), tid, []byte("x"), nil), ErrDataChannelClosed) {
		t.Fatal("nil Send")
	}

	s := NewDataChannelSender(DataChannelOptions{InitialCreditFrames: math.MaxUint32 - 2})
	s.GrantCredit(100)
	if s.Credits() != math.MaxUint32 {
		t.Fatalf("Credits = %d, want MaxUint32", s.Credits())
	}
	s.Close()
	if !errors.Is(s.Send(context.Background(), tid, []byte("x"), nil), ErrDataChannelClosed) {
		t.Fatal("closed Send")
	}
}

func TestBindBinaryCallRequiresAcceptedPeer(t *testing.T) {
	r := newReceiveRig(t)
	id, peer := r.state.ID, r.callee.Config.Credential.Owner
	if _, err := r.caller.BindBinaryCall(id, peer, true); !errors.Is(err, circuit.ErrInvalid) {
		t.Fatalf("ringing call: %v", err)
	}
	acceptCall(t, r)
	for _, bad := range []nex.Public{{}, r.caller.Config.Credential.Owner} {
		if _, err := r.caller.BindBinaryCall(id, bad, true); !errors.Is(err, circuit.ErrInvalid) {
			t.Fatalf("untrusted peer: %v", err)
		}
	}
	if _, err := r.caller.BindBinaryCall(id, peer, false); !errors.Is(err, ErrDataChannelClosed) || r.caller.BinaryDataChannelEnabled(id) {
		t.Fatal("invalid binding enabled the channel", err)
	}
}

func TestBinaryCallPinsChannelAndCall(t *testing.T) {
	l := newDCLink(t, DataChannelOptions{})
	id, p := l.callID, l.caller
	bind := func(enable bool) BinaryCall {
		t.Helper()
		b, err := p.BindBinaryCall(id, l.callee.Config.Credential.Owner, enable)
		if err != nil || !b.Ready() {
			t.Fatal("bind", err)
		}
		return b
	}
	first := bind(true)
	second := bind(false)
	l.callee.EnableBinaryDataChannel(id, true)
	got := make(chan []byte, 1)
	l.callee.HandleData("bound:", func(_ string, _ nex.Public, data []byte) (string, error) {
		got <- bytes.Clone(data)
		return "", nil
	})
	body := deterministicPayload("bound:", 90<<10)
	if _, err := first.SendData(t.Context(), body); err != nil {
		t.Fatal(err)
	}
	select {
	case data := <-got:
		if !bytes.Equal(data, body) {
			t.Fatal("payload changed")
		}
	default:
		t.Fatal("missing payload")
	}
	p.EnableBinaryDataChannel(id, false)
	current := bind(true)
	for _, old := range []BinaryCall{first, second} {
		if env, err := old.SendData(t.Context(), body); old.Ready() || !errors.Is(err, ErrDataChannelClosed) || env.Outcome != delivery.CallClosed {
			t.Fatalf("reused retired binding: %+v %v", env, err)
		}
	}
	p.mu.Lock()
	old := p.calls[id]
	channel := old.dc
	p.mu.Unlock()
	// Hold the operation lock across retirement just as a queued frame would.
	old.opMu.Lock()
	done := make(chan error, 1)
	go func() {
		_, err := p.actOnChannel(t.Context(), id, "agree", "queued", old, channel)
		done <- err
	}()
	p.EnableBinaryDataChannel(id, false)
	bind(true)
	old.opMu.Unlock()
	if err := <-done; !errors.Is(err, ErrDataChannelClosed) {
		t.Fatalf("queued frame used a replacement channel: %v", err)
	}
	if current.Ready() {
		t.Fatal("replaced channel still ready")
	}
	last := bind(false)
	p.mu.Lock()
	replacement := &liveCall{State: old.State, Key: bytes.Clone(old.Key)}
	p.mu.Unlock()
	p.forget(id, old)
	p.mu.Lock()
	p.calls[id] = replacement
	p.mu.Unlock()
	bind(true)
	if _, err := last.SendData(t.Context(), body); last.Ready() || !errors.Is(err, ErrDataChannelClosed) {
		t.Fatalf("reused call ID: %v", err)
	}
}

func TestDataChannelV2DefaultOffAndDisabledDrop(t *testing.T) {
	l := newDCLink(t, DataChannelOptions{})
	if l.caller.BinaryDataChannelEnabled(l.callID) || l.callee.BinaryDataChannelEnabled(l.callID) {
		t.Fatal("binary data channel must default to false")
	}
	// Unknown call is a safe no-op.
	l.caller.EnableBinaryDataChannel("nonexistent", true)
	if l.caller.BinaryDataChannelEnabled("nonexistent") {
		t.Fatal("unknown call reported enabled")
	}

	var got [][]byte
	l.callee.HandleData("v1-", func(_ string, _ nex.Public, payload []byte) (string, error) {
		got = append(got, bytes.Clone(payload))
		return "", nil
	})
	l.callee.HandleData(DataChannelV2Magic, func(_ string, _ nex.Public, payload []byte) (string, error) {
		t.Error("v2 magic reached HandleData while disabled")
		return "", nil
	})

	// Small v1 payload travels raw single-packet (no CLKD\x02).
	small := []byte("v1-hello")
	if _, err := l.caller.SendData(context.Background(), l.callID, small); err != nil {
		t.Fatal(err)
	}
	// Large v1 payload (>60 KiB) uses legacy comlink-agree-chunk-v1\n framing.
	large := append([]byte("v1-"), bytes.Repeat([]byte("A"), 70*1024)...)
	if _, err := l.caller.SendData(context.Background(), l.callID, large); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || !bytes.Equal(got[0], small) || !bytes.Equal(got[1], large) {
		t.Fatalf("v1 deliveries mismatch: count=%d", len(got))
	}
	l.wireMu.Lock()
	if IsDataChannelV2Frame(l.c2sRaw[0]) || !bytes.Equal(l.c2sRaw[0], small) {
		t.Fatalf("small v1 frame unexpected: %q", l.c2sRaw[0])
	}
	if !IsChunk(l.c2sRaw[1]) || IsDataChannelV2Frame(l.c2sRaw[1]) {
		t.Fatalf("large v1 frame did not use legacy chunking: prefix=%q", l.c2sRaw[1][:min(32, len(l.c2sRaw[1]))])
	}
	l.wireMu.Unlock()

	// Inbound v2 DATA, CREDIT, ABORT on disabled call are silently dropped and increment DroppedDataCount.
	tid := NewDataChannelTransferID()
	dataFrame, _ := EncodeDataFrame(DataFrame{TransferID: tid, SHA256: sha256.Sum256([]byte("v1-x")), Seq: 0, Total: 1, TotalBytes: 4, Payload: []byte("v1-x")})
	credFrame, _ := EncodeCreditFrame(1)
	abortFrame, _ := EncodeAbortFrame(tid, AbortCanceled, "bye")
	for _, raw := range [][]byte{dataFrame, credFrame, abortFrame} {
		if err := l.sealAndDeliver(&l.c2sMu, l.caller, l.callee, l.callID, "agree", raw); err != nil {
			t.Fatal(err)
		}
	}
	if count := l.callee.DroppedDataCount(); count != 3 {
		t.Fatalf("DroppedDataCount = %d, want 3", count)
	}
	if l.callee.CallCountForTest() != 1 {
		t.Fatal("disabled v2 frames closed the call")
	}

	// On enabled call, malformed v2 frame and unmatched payload increment DroppedDataCount without closing call.
	l.callee.EnableBinaryDataChannel(l.callID, true)
	l.callee.EnableBinaryDataChannel(l.callID, true) // idempotent
	if err := l.sealAndDeliver(&l.c2sMu, l.caller, l.callee, l.callID, "agree", []byte("CLKD\x02\x63\x00\x00")); err != nil {
		t.Fatal(err)
	}
	unmatched, _ := EncodeDataFrame(DataFrame{TransferID: NewDataChannelTransferID(), SHA256: sha256.Sum256([]byte("nope")), Seq: 0, Total: 1, TotalBytes: 4, Payload: []byte("nope")})
	if err := l.sealAndDeliver(&l.c2sMu, l.caller, l.callee, l.callID, "agree", unmatched); err != nil {
		t.Fatal(err)
	}
	if count := l.callee.DroppedDataCount(); count != 5 {
		t.Fatalf("DroppedDataCount = %d, want 5", count)
	}
	if l.callee.CallCountForTest() != 1 {
		t.Fatal("malformed/unmatched v2 frame closed the call")
	}
}

func TestDataChannelV2SmallMultiMiBAndMutexClearing(t *testing.T) {
	l := newDCLink(t, DataChannelOptions{})
	l.caller.EnableBinaryDataChannel(l.callID, true)
	l.callee.EnableBinaryDataChannel(l.callID, true)

	var mu sync.Mutex
	var got [][]byte
	var captured []byte
	l.callee.HandleData("bin:", func(call string, _ nex.Public, payload []byte) (string, error) {
		if !l.callee.mu.TryLock() {
			t.Error("HandleData invoked with Phone.mu held")
		} else {
			l.callee.mu.Unlock()
		}
		if !l.callee.BinaryDataChannelEnabled(call) {
			t.Error("re-entrant BinaryDataChannelEnabled returned false")
		}
		mu.Lock()
		got = append(got, bytes.Clone(payload))
		captured = payload
		mu.Unlock()
		return "", nil
	})
	var agreeGot []byte
	l.callee.HandleData("comlink-agreement-v3\n", func(_ string, _ nex.Public, payload []byte) (string, error) {
		agreeGot = bytes.Clone(payload)
		return "", nil
	})

	small := deterministicPayload("bin:", 17)
	if _, err := l.caller.SendData(context.Background(), l.callID, small); err != nil {
		t.Fatal(err)
	}
	for i, b := range captured {
		if b != 0 {
			t.Fatalf("delivered payload byte %d not cleared: 0x%02x", i, b)
		}
	}

	multi := deterministicPayload("bin:", 3<<20+1234) // ~3 MiB (> 2 MiB v1 cap)
	if _, err := l.caller.SendData(context.Background(), l.callID, multi); err != nil {
		t.Fatal(err)
	}
	agree := []byte("comlink-agreement-v3\n{\"ok\":true}")
	if _, err := l.caller.SendData(context.Background(), l.callID, agree); err != nil {
		t.Fatal(err)
	}

	mu.Lock()
	if len(got) != 2 || !bytes.Equal(got[0], small) || !bytes.Equal(got[1], multi) {
		t.Fatalf("received mismatch: count=%d", len(got))
	}
	mu.Unlock()
	if !bytes.Equal(agreeGot, agree) {
		t.Fatalf("agreement payload mismatch: %q", agreeGot)
	}
	l.wireMu.Lock()
	dataFrames := 0
	for _, raw := range l.c2sRaw {
		if !IsDataChannelV2Frame(raw) {
			t.Fatal("non-v2 frame emitted when v2 enabled")
		}
		if len(raw) > circuit.MaxText {
			t.Fatalf("frame len %d > circuit.MaxText %d", len(raw), circuit.MaxText)
		}
		f, err := DecodeDataFrame(raw)
		if err != nil {
			t.Fatalf("DecodeDataFrame: %v", err)
		}
		if f.Kind == DataFrameData {
			dataFrames++
			if len(raw) != DataChannelV2DataHeaderBytes+len(f.Payload) {
				t.Fatalf("unexpected overhead: len=%d payload=%d", len(raw), len(f.Payload))
			}
		}
	}
	l.wireMu.Unlock()
	if dataFrames < 50 {
		t.Fatalf("expected >=50 DATA frames for 3 MiB transfer, got %d", dataFrames)
	}
	if l.calleeInFlight() != 0 {
		t.Fatalf("callee inFlight = %d, want 0", l.calleeInFlight())
	}

	// Verify panic inside HandleData still clears the delivered slice.
	var panicBuf []byte
	l.callee.HandleData("pan:", func(_ string, _ nex.Public, payload []byte) (string, error) {
		panicBuf = payload
		panic("boom")
	})
	func() {
		defer func() { _ = recover() }()
		_, _ = l.caller.SendData(context.Background(), l.callID, []byte("pan:secret"))
	}()
	for i, b := range panicBuf {
		if b != 0 {
			t.Fatalf("panic payload byte %d not cleared: 0x%02x", i, b)
		}
	}

	// Verify "say" packet cannot spoof CLKD\x02 v2 frames.
	if err := l.sealAndDeliver(&l.c2sMu, l.caller, l.callee, l.callID, "say", []byte("CLKD\x02\x63\x00\x00")); err != nil {
		t.Fatal(err)
	}
	if l.callee.DroppedDataCount() != 0 {
		t.Fatalf("say packet incremented DroppedDataCount to %d", l.callee.DroppedDataCount())
	}
}

func TestDataChannelV2OutOfOrderCorruptAndOversized(t *testing.T) {
	opts := DataChannelOptions{
		MaxMessageBytes:      16 * 1024,
		MaxInFlightBytes:     64 * 1024,
		InitialCreditFrames:  32,
		MaxFramePayloadBytes: 1024,
	}
	l := newDCLink(t, opts)
	l.caller.EnableBinaryDataChannel(l.callID, true)
	l.callee.EnableBinaryDataChannel(l.callID, true)

	var got [][]byte
	l.callee.HandleData("ooo:", func(_ string, _ nex.Public, payload []byte) (string, error) {
		got = append(got, bytes.Clone(payload))
		return "", nil
	})

	// Reverse order of all frames of a 10-frame transfer.
	var buf [][]byte
	l.wireMu.Lock()
	l.c2sHook = func(raw []byte) ([][]byte, bool) {
		f, err := DecodeDataFrame(raw)
		if err == nil && f.Kind == DataFrameData {
			buf = append(buf, bytes.Clone(raw))
			if uint32(len(buf)) == f.Total {
				rev := make([][]byte, len(buf))
				for i := range buf {
					rev[i] = buf[len(buf)-1-i]
				}
				buf = nil
				return rev, false
			}
			return nil, true
		}
		return [][]byte{raw}, false
	}
	l.wireMu.Unlock()

	msg := deterministicPayload("ooo:", 9500)
	if _, err := l.caller.SendData(context.Background(), l.callID, msg); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || !bytes.Equal(got[0], msg) {
		t.Fatalf("out-of-order delivery mismatch: count=%d", len(got))
	}

	// Corrupted payload triggers SHA-256 rejection, DroppedDataCount increment, and ABORT.
	l.wireMu.Lock()
	l.c2sHook = func(raw []byte) ([][]byte, bool) {
		cp := bytes.Clone(raw)
		cp[len(cp)-1] ^= 0xff
		return [][]byte{cp}, false
	}
	l.wireMu.Unlock()
	if _, err := l.caller.SendData(context.Background(), l.callID, []byte("ooo:corrupt")); err != nil {
		t.Fatal(err)
	}
	l.waitForAbort(false, AbortDigestMismatch, 2*time.Second)
	if len(got) != 1 || l.callee.DroppedDataCount() != 1 || l.calleeInFlight() != 0 {
		t.Fatalf("corrupt frame handling: got=%d dropped=%d inFlight=%d", len(got), l.callee.DroppedDataCount(), l.calleeInFlight())
	}

	// Oversized message rejected at sender without emitting frames.
	l.wireMu.Lock()
	l.c2sHook = nil
	before := len(l.c2sRaw)
	l.wireMu.Unlock()
	if _, err := l.caller.SendData(context.Background(), l.callID, make([]byte, opts.MaxMessageBytes+1)); !errors.Is(err, ErrDataMessageTooLarge) {
		t.Fatalf("sender oversized err=%v, want ErrDataMessageTooLarge", err)
	}
	l.wireMu.Lock()
	after := len(l.c2sRaw)
	l.wireMu.Unlock()
	if after != before {
		t.Fatalf("sender emitted %d frames for oversized message", after-before)
	}

	// Oversized frame arriving at receiver triggers AbortMessageTooLarge and DroppedDataCount.
	rawBig, err := EncodeDataFrame(DataFrame{
		TransferID: NewDataChannelTransferID(),
		Seq:        0,
		Total:      32,
		TotalBytes: uint64(opts.MaxMessageBytes + 1),
		Payload:    make([]byte, 1024),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := l.sealAndDeliver(&l.c2sMu, l.caller, l.callee, l.callID, "agree", rawBig); err != nil {
		t.Fatal(err)
	}
	l.waitForAbort(false, AbortMessageTooLarge, 2*time.Second)
	if l.callee.DroppedDataCount() != 2 || l.calleeInFlight() != 0 {
		t.Fatalf("receiver oversized: dropped=%d inFlight=%d", l.callee.DroppedDataCount(), l.calleeInFlight())
	}
}

func TestDataChannelV2CreditBackpressureCancelAndTeardown(t *testing.T) {
	opts := DataChannelOptions{
		MaxMessageBytes:      64 * 1024,
		MaxInFlightBytes:     256 * 1024,
		InitialCreditFrames:  2,
		CreditBatchFrames:    1,
		MaxFramePayloadBytes: 1024,
	}

	// 1. Backpressure blocks at 2 frames, completes once CREDIT released.
	l := newDCLink(t, opts)
	l.caller.EnableBinaryDataChannel(l.callID, true)
	l.callee.EnableBinaryDataChannel(l.callID, true)
	l.setHoldCredits(true)
	gotCh := make(chan []byte, 1)
	l.callee.HandleData("bp:", func(_ string, _ nex.Public, payload []byte) (string, error) {
		gotCh <- bytes.Clone(payload)
		return "", nil
	})
	payload := deterministicPayload("bp:", 6*1024)
	errCh := make(chan error, 1)
	go func() {
		_, err := l.caller.SendData(context.Background(), l.callID, payload)
		errCh <- err
	}()
	l.waitC2SFrames(2, 2*time.Second)
	select {
	case err := <-errCh:
		t.Fatalf("SendData returned early while blocked on credit: %v", err)
	case <-time.After(40 * time.Millisecond):
	}
	l.wireMu.Lock()
	sentWhileBlocked := l.c2sFrameCount
	l.wireMu.Unlock()
	if sentWhileBlocked != 2 {
		t.Fatalf("sentWhileBlocked = %d, want 2", sentWhileBlocked)
	}
	l.releaseCredits()
	if err := <-errCh; err != nil {
		t.Fatalf("SendData after credit release: %v", err)
	}
	if !bytes.Equal(<-gotCh, payload) {
		t.Fatal("backpressure payload mismatch")
	}

	// 2. Context cancel unblocks promptly and queues AbortCanceled clearing receiver buffer.
	l2 := newDCLink(t, opts)
	l2.caller.EnableBinaryDataChannel(l2.callID, true)
	l2.callee.EnableBinaryDataChannel(l2.callID, true)
	l2.setHoldCredits(true)
	ctx, cancel := context.WithCancel(context.Background())
	errCh2 := make(chan error, 1)
	go func() {
		_, err := l2.caller.SendData(ctx, l2.callID, payload)
		errCh2 <- err
	}()
	l2.waitC2SFrames(2, 2*time.Second)
	cancel()
	select {
	case err := <-errCh2:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancel err = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("SendData did not unblock on context cancel")
	}
	l2.waitForAbort(true, AbortCanceled, 2*time.Second)
	deadline := time.Now().Add(2 * time.Second)
	for l2.calleeInFlight() != 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if l2.calleeInFlight() != 0 {
		t.Fatalf("callee inFlight after cancel ABORT = %d, want 0", l2.calleeInFlight())
	}

	// 3. Peer ABORT wakes the blocked transfer with ErrDataChannelAborted.
	l3 := newDCLink(t, opts)
	l3.caller.EnableBinaryDataChannel(l3.callID, true)
	l3.callee.EnableBinaryDataChannel(l3.callID, true)
	l3.setHoldCredits(true)
	errCh3 := make(chan error, 1)
	go func() {
		_, err := l3.caller.SendData(context.Background(), l3.callID, payload)
		errCh3 <- err
	}()
	l3.waitC2SFrames(2, 2*time.Second)
	l3.wireMu.Lock()
	firstFrame, _ := DecodeDataFrame(l3.c2sRaw[0])
	l3.wireMu.Unlock()
	abRaw, _ := EncodeAbortFrame(firstFrame.TransferID, AbortBudgetExceeded, "full")
	if err := l3.sealAndDeliver(&l3.s2cMu, l3.callee, l3.caller, l3.callID, "agree", abRaw); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-errCh3:
		var abErr *DataChannelAbortError
		if !errors.Is(err, ErrDataChannelAborted) || !errors.As(err, &abErr) || abErr.Code != AbortBudgetExceeded {
			t.Fatalf("abort err = %v, want AbortBudgetExceeded", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("SendData did not unblock on peer ABORT")
	}

	// 4. Call teardown variants all wake blocked sender with ErrDataChannelClosed.
	for _, kind := range []string{"hangup", "closed", "close_phone", "disable"} {
		t.Run(kind, func(t *testing.T) {
			lt := newDCLink(t, opts)
			lt.caller.EnableBinaryDataChannel(lt.callID, true)
			lt.callee.EnableBinaryDataChannel(lt.callID, true)
			lt.setHoldCredits(true)
			ch := make(chan error, 1)
			go func() {
				_, err := lt.caller.SendData(context.Background(), lt.callID, payload)
				ch <- err
			}()
			lt.waitC2SFrames(2, 2*time.Second)
			switch kind {
			case "hangup":
				lt.sendSignedControl(&lt.s2cMu, lt.callee, lt.caller, "hangup")
			case "closed":
				lt.caller.receive(Event{Type: "closed", Call: lt.callID})
			case "close_phone":
				lt.caller.Close()
			case "disable":
				lt.caller.EnableBinaryDataChannel(lt.callID, false)
			}
			select {
			case err := <-ch:
				if !errors.Is(err, ErrDataChannelClosed) {
					t.Fatalf("%s: err = %v, want ErrDataChannelClosed", kind, err)
				}
			case <-time.After(2 * time.Second):
				t.Fatalf("%s: SendData did not unblock", kind)
			}
			if kind == "close_phone" || kind == "disable" {
				if lt.caller.BinaryDataChannelEnabled(lt.callID) {
					t.Fatalf("%s: v2 still enabled", kind)
				}
			}
			// Closing callee also releases any buffered partial transfer.
			lt.callee.Close()
			if lt.calleeInFlight() != 0 {
				t.Fatalf("%s: callee inFlight != 0 after Close", kind)
			}
		})
	}

	// 5. Valid "reject" on a ringing call wakes blocked credit waiters and drops call state.
	t.Run("reject", func(t *testing.T) {
		rig := newReceiveRig(t)
		rig.caller.dataChannelOpts = opts.WithDefaults()
		t.Cleanup(func() {
			rig.caller.Close()
			rig.callee.Close()
		})
		callID := rig.state.ID
		rig.caller.EnableBinaryDataChannel(callID, true)
		rig.caller.mu.Lock()
		dc := rig.caller.calls[callID].dc
		rig.caller.mu.Unlock()
		tid := NewDataChannelTransferID()
		for i := uint32(0); i < opts.InitialCreditFrames; i++ {
			if err := dc.sender.AcquireCredit(context.Background(), tid); err != nil {
				t.Fatal(err)
			}
		}
		ch := make(chan error, 1)
		go func() {
			ch <- dc.sender.AcquireCredit(context.Background(), tid)
		}()
		rejectPkt := circuit.Packet{
			Kind:     "comlink.circuit",
			Call:     callID,
			Epoch:    rig.state.Dial.Epoch,
			From:     rig.callee.Config.Credential.Number,
			To:       rig.caller.Config.Credential.Number,
			Type:     "reject",
			Seq:      1,
			Previous: rig.state.Dial.Hash(),
		}
		rejectPkt.Sign(rig.callee.Config.Identity)
		rig.caller.receive(Event{Type: "reject", Call: callID, Packet: rejectPkt})
		select {
		case err := <-ch:
			if !errors.Is(err, ErrDataChannelClosed) {
				t.Fatalf("reject: err = %v, want ErrDataChannelClosed", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("reject: AcquireCredit did not unblock")
		}
		if rig.caller.CallCountForTest() != 0 || rig.caller.BinaryDataChannelEnabled(callID) {
			t.Fatalf("reject: call not cleaned up (calls=%d enabled=%v)", rig.caller.CallCountForTest(), rig.caller.BinaryDataChannelEnabled(callID))
		}
	})
}

func TestDataChannelV2ConcurrentTransfers(t *testing.T) {
	opts := DataChannelOptions{
		MaxMessageBytes:        1 << 20,
		MaxInFlightBytes:       16 << 20,
		MaxConcurrentTransfers: 16,
		InitialCreditFrames:    4,
		CreditBatchFrames:      2,
		MaxFramePayloadBytes:   4096,
	}
	l := newDCLink(t, opts)
	l.caller.EnableBinaryDataChannel(l.callID, true)
	l.callee.EnableBinaryDataChannel(l.callID, true)

	const workers = 8
	expected := make(map[[32]byte]int)
	var payloads [][]byte
	dupPayload := deterministicPayload("con:", 32*1024)
	for i := 0; i < workers; i++ {
		var p []byte
		if i < 2 {
			p = bytes.Clone(dupPayload) // identical payloads concurrently
		} else {
			p = deterministicPayload("con:", 20*1024+i*3571)
			p[4] = byte(i)
		}
		payloads = append(payloads, p)
		expected[sha256.Sum256(p)]++
	}

	var mu sync.Mutex
	got := make(map[[32]byte]int)
	totalGot := 0
	l.callee.HandleData("con:", func(_ string, _ nex.Public, payload []byte) (string, error) {
		sum := sha256.Sum256(payload)
		mu.Lock()
		got[sum]++
		totalGot++
		mu.Unlock()
		return "", nil
	})

	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(p []byte) {
			defer wg.Done()
			if _, err := l.caller.SendData(context.Background(), l.callID, p); err != nil {
				errs <- err
			}
		}(payloads[i])
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent SendData error: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if totalGot != workers || len(got) != len(expected) {
		t.Fatalf("received %d (%d unique), want %d (%d unique)", totalGot, len(got), workers, len(expected))
	}
	for k, want := range expected {
		if got[k] != want {
			t.Fatalf("hash %x count=%d, want %d", k[:4], got[k], want)
		}
	}
	if l.calleeInFlight() != 0 {
		t.Fatalf("callee inFlight = %d, want 0", l.calleeInFlight())
	}
}
