package endpoint

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/WillBeebe/nexum/v3/circuit"
)

const (
	// CapabilityDataChannelV2 advertises support for binary data-channel v2
	// framing with receiver-driven credit flow control over "agree" packets.
	CapabilityDataChannelV2 = "comlink/data-channel-v2"

	// DataChannelV2Magic is the 5-byte binary prefix distinguishing v2 frames
	// from legacy UTF-8/JSON "agree" payloads (v1 chunks, agreements, cards).
	DataChannelV2Magic = "CLKD\x02"

	dataChannelCommonHeaderBytes = 8
	// DataChannelV2DataHeaderBytes is the fixed header size of a DATA frame:
	// magic(5) + kind(1) + flags(1) + reserved(1) + transferID(16) +
	// sha256(32) + seq(4) + total(4) + totalBytes(8) = 72 bytes.
	DataChannelV2DataHeaderBytes = 72
	// DataChannelV2MaxPayloadBytes is the maximum raw payload carried per DATA
	// frame while fitting strictly inside circuit.MaxText (65536 bytes).
	DataChannelV2MaxPayloadBytes = circuit.MaxText - DataChannelV2DataHeaderBytes

	// DataChannelV2CreditFrameBytes is the exact encoded length of a CREDIT frame:
	// common(8) + frames(4) = 12 bytes.
	DataChannelV2CreditFrameBytes = 12

	dataChannelAbortMinBytes = 27 // common(8) + transferID(16) + code(1) + reasonLen(2)
	// MaxDataChannelAbortReasonBytes bounds the optional UTF-8 reason string on ABORT frames.
	MaxDataChannelAbortReasonBytes = 128

	DefaultDataChannelMaxMessageBytes        = 32 << 20  // 32 MiB
	DefaultDataChannelMaxInFlightBytes       = 128 << 20 // 128 MiB
	DefaultDataChannelMaxConcurrentTransfers = 16
	DefaultDataChannelInitialCreditFrames    = 64

	maxRecentAbortedTransfers = 256
	maxPendingAbortFrames     = 64
)

// DataFrameKind identifies the binary v2 data-channel frame type.
type DataFrameKind uint8

const (
	DataFrameData   DataFrameKind = 1
	DataFrameCredit DataFrameKind = 2
	DataFrameAbort  DataFrameKind = 3
)

// DataChannelAbortCode identifies why a binary data-channel v2 transfer aborted.
type DataChannelAbortCode uint8

const (
	AbortInvalidFrame     DataChannelAbortCode = 1
	AbortMessageTooLarge  DataChannelAbortCode = 2
	AbortBudgetExceeded   DataChannelAbortCode = 3
	AbortTooManyTransfers DataChannelAbortCode = 4
	AbortDigestMismatch   DataChannelAbortCode = 5
	AbortClosed           DataChannelAbortCode = 6
	AbortCanceled         DataChannelAbortCode = 7
)

var (
	ErrInvalidDataFrame     = errors.New("handset: invalid data-channel v2 frame")
	ErrDataMessageTooLarge  = errors.New("handset: data-channel message exceeds maximum size")
	ErrDataBudgetExceeded   = errors.New("handset: data-channel in-flight memory budget exceeded")
	ErrDataTooManyTransfers = errors.New("handset: too many concurrent data-channel transfers")
	ErrDataDigestMismatch   = errors.New("handset: data-channel payload SHA-256 mismatch")
	ErrDataChannelClosed    = errors.New("handset: data channel closed")
	ErrDataChannelAborted   = errors.New("handset: data-channel transfer aborted")
)

// DataChannelAbortError reports a structured peer or local transfer abort.
type DataChannelAbortError struct {
	TransferID [16]byte
	Code       DataChannelAbortCode
	Reason     string
}

func (e *DataChannelAbortError) Error() string {
	if e == nil {
		return ErrDataChannelAborted.Error()
	}
	if e.Reason != "" {
		return fmt.Sprintf("handset: data-channel transfer aborted (code=%d): %s", e.Code, e.Reason)
	}
	return fmt.Sprintf("handset: data-channel transfer aborted (code=%d)", e.Code)
}

func (e *DataChannelAbortError) Unwrap() error { return ErrDataChannelAborted }

// DataChannelOptions configures memory bounds and credit flow control for
// binary data-channel v2. Zero fields fall back to safe defaults.
type DataChannelOptions struct {
	MaxMessageBytes        int
	MaxInFlightBytes       int
	MaxConcurrentTransfers int
	InitialCreditFrames    uint32
	CreditBatchFrames      uint32
	MaxFramePayloadBytes   int
}

// WithDefaults returns a copy of o with zero/invalid fields populated with safe defaults.
func (o DataChannelOptions) WithDefaults() DataChannelOptions {
	if o.MaxMessageBytes <= 0 {
		o.MaxMessageBytes = DefaultDataChannelMaxMessageBytes
	}
	if o.MaxInFlightBytes <= 0 {
		o.MaxInFlightBytes = DefaultDataChannelMaxInFlightBytes
	}
	if o.MaxConcurrentTransfers <= 0 {
		o.MaxConcurrentTransfers = DefaultDataChannelMaxConcurrentTransfers
	}
	if o.InitialCreditFrames == 0 {
		o.InitialCreditFrames = DefaultDataChannelInitialCreditFrames
	}
	if o.MaxFramePayloadBytes <= 0 || o.MaxFramePayloadBytes > DataChannelV2MaxPayloadBytes {
		o.MaxFramePayloadBytes = DataChannelV2MaxPayloadBytes
	}
	if o.CreditBatchFrames == 0 {
		batch := o.InitialCreditFrames / 4
		if batch == 0 {
			batch = 1
		}
		o.CreditBatchFrames = batch
	} else if o.CreditBatchFrames > o.InitialCreditFrames {
		o.CreditBatchFrames = o.InitialCreditFrames
	}
	return o
}

// DataFrame represents a decoded binary data-channel v2 frame.
type DataFrame struct {
	Kind       DataFrameKind
	TransferID [16]byte
	SHA256     [32]byte
	Seq        uint32
	Total      uint32
	TotalBytes uint64
	Payload    []byte
	Credits    uint32
	AbortCode  DataChannelAbortCode
	Reason     string
}

// NewDataChannelTransferID generates a random 128-bit transfer identifier.
func NewDataChannelTransferID() [16]byte {
	var id [16]byte
	_, _ = rand.Read(id[:])
	return id
}

// IsDataChannelV2Frame reports whether plain starts with DataChannelV2Magic.
func IsDataChannelV2Frame(plain []byte) bool {
	return len(plain) >= len(DataChannelV2Magic) && string(plain[:len(DataChannelV2Magic)]) == DataChannelV2Magic
}

// EncodeDataFrame serializes a DATA frame strictly <= circuit.MaxText.
func EncodeDataFrame(f DataFrame) ([]byte, error) {
	if f.Kind == 0 {
		f.Kind = DataFrameData
	}
	if f.Kind != DataFrameData {
		return nil, ErrInvalidDataFrame
	}
	if f.Total == 0 || f.Seq >= f.Total || f.TotalBytes == 0 ||
		len(f.Payload) == 0 || len(f.Payload) > DataChannelV2MaxPayloadBytes ||
		uint64(len(f.Payload)) > f.TotalBytes || uint64(f.Total) > f.TotalBytes {
		return nil, ErrInvalidDataFrame
	}
	buf := make([]byte, DataChannelV2DataHeaderBytes+len(f.Payload))
	copy(buf[:5], DataChannelV2Magic)
	buf[5] = byte(DataFrameData)
	// buf[6], buf[7] are flags=0, reserved=0.
	copy(buf[8:24], f.TransferID[:])
	copy(buf[24:56], f.SHA256[:])
	binary.BigEndian.PutUint32(buf[56:60], f.Seq)
	binary.BigEndian.PutUint32(buf[60:64], f.Total)
	binary.BigEndian.PutUint64(buf[64:72], f.TotalBytes)
	copy(buf[72:], f.Payload)
	return buf, nil
}

// EncodeCreditFrame serializes a CREDIT frame granting frames additional DATA frames.
func EncodeCreditFrame(frames uint32) ([]byte, error) {
	if frames == 0 {
		return nil, ErrInvalidDataFrame
	}
	buf := make([]byte, DataChannelV2CreditFrameBytes)
	copy(buf[:5], DataChannelV2Magic)
	buf[5] = byte(DataFrameCredit)
	binary.BigEndian.PutUint32(buf[8:12], frames)
	return buf, nil
}

// EncodeAbortFrame serializes an ABORT frame with a bounded reason string.
func EncodeAbortFrame(transferID [16]byte, code DataChannelAbortCode, reason string) ([]byte, error) {
	if code == 0 {
		return nil, ErrInvalidDataFrame
	}
	reason = boundAbortReason(reason)
	buf := make([]byte, dataChannelAbortMinBytes+len(reason))
	copy(buf[:5], DataChannelV2Magic)
	buf[5] = byte(DataFrameAbort)
	copy(buf[8:24], transferID[:])
	buf[24] = byte(code)
	binary.BigEndian.PutUint16(buf[25:27], uint16(len(reason)))
	copy(buf[27:], reason)
	return buf, nil
}

func boundAbortReason(s string) string {
	if len(s) == 0 {
		return ""
	}
	out := make([]byte, 0, min(len(s), MaxDataChannelAbortReasonBytes))
	for _, r := range s {
		if r < 32 || r == 127 || r == utf8.RuneError {
			continue
		}
		var tmp [utf8.UTFMax]byte
		n := utf8.EncodeRune(tmp[:], r)
		if len(out)+n > MaxDataChannelAbortReasonBytes {
			break
		}
		out = append(out, tmp[:n]...)
	}
	return string(out)
}

// DecodeDataFrame parses a raw binary data-channel v2 frame without copying the
// payload slice on DATA frames (the caller must copy if retaining past plain's lifetime).
func DecodeDataFrame(plain []byte) (DataFrame, error) {
	if len(plain) < dataChannelCommonHeaderBytes || len(plain) > circuit.MaxText || !IsDataChannelV2Frame(plain) {
		return DataFrame{}, ErrInvalidDataFrame
	}
	if plain[6] != 0 || plain[7] != 0 {
		return DataFrame{}, ErrInvalidDataFrame
	}
	kind := DataFrameKind(plain[5])
	switch kind {
	case DataFrameData:
		if len(plain) <= DataChannelV2DataHeaderBytes {
			return DataFrame{}, ErrInvalidDataFrame
		}
		var f DataFrame
		f.Kind = DataFrameData
		copy(f.TransferID[:], plain[8:24])
		copy(f.SHA256[:], plain[24:56])
		f.Seq = binary.BigEndian.Uint32(plain[56:60])
		f.Total = binary.BigEndian.Uint32(plain[60:64])
		f.TotalBytes = binary.BigEndian.Uint64(plain[64:72])
		f.Payload = plain[DataChannelV2DataHeaderBytes:]
		if f.Total == 0 || f.Seq >= f.Total || f.TotalBytes == 0 ||
			uint64(len(f.Payload)) > f.TotalBytes || uint64(f.Total) > f.TotalBytes {
			return DataFrame{}, ErrInvalidDataFrame
		}
		return f, nil
	case DataFrameCredit:
		if len(plain) != DataChannelV2CreditFrameBytes {
			return DataFrame{}, ErrInvalidDataFrame
		}
		frames := binary.BigEndian.Uint32(plain[8:12])
		if frames == 0 {
			return DataFrame{}, ErrInvalidDataFrame
		}
		return DataFrame{Kind: DataFrameCredit, Credits: frames}, nil
	case DataFrameAbort:
		if len(plain) < dataChannelAbortMinBytes {
			return DataFrame{}, ErrInvalidDataFrame
		}
		code := DataChannelAbortCode(plain[24])
		if code == 0 {
			return DataFrame{}, ErrInvalidDataFrame
		}
		rlen := int(binary.BigEndian.Uint16(plain[25:27]))
		if rlen > MaxDataChannelAbortReasonBytes || len(plain) != dataChannelAbortMinBytes+rlen {
			return DataFrame{}, ErrInvalidDataFrame
		}
		var tid [16]byte
		copy(tid[:], plain[8:24])
		return DataFrame{
			Kind:       DataFrameAbort,
			TransferID: tid,
			AbortCode:  code,
			Reason:     boundAbortReason(string(plain[27:])),
		}, nil
	default:
		return DataFrame{}, ErrInvalidDataFrame
	}
}

// SplitDataChannelV2 splits payload into encoded binary v2 DATA frames using opts.
func SplitDataChannelV2(transferID [16]byte, payload []byte, opts DataChannelOptions) ([][]byte, error) {
	opts = opts.WithDefaults()
	if len(payload) == 0 {
		return nil, ErrInvalidDataFrame
	}
	if len(payload) > opts.MaxMessageBytes {
		return nil, ErrDataMessageTooLarge
	}
	sum := sha256.Sum256(payload)
	chunkSize := opts.MaxFramePayloadBytes
	total := (len(payload) + chunkSize - 1) / chunkSize
	if total <= 0 || uint64(total) > math.MaxUint32 {
		return nil, ErrDataMessageTooLarge
	}
	frames := make([][]byte, 0, total)
	for i := 0; i < total; i++ {
		start := i * chunkSize
		end := min(start+chunkSize, len(payload))
		enc, err := EncodeDataFrame(DataFrame{
			Kind:       DataFrameData,
			TransferID: transferID,
			SHA256:     sum,
			Seq:        uint32(i),
			Total:      uint32(total),
			TotalBytes: uint64(len(payload)),
			Payload:    payload[start:end],
		})
		if err != nil {
			for _, f := range frames {
				clear(f)
			}
			return nil, err
		}
		frames = append(frames, enc)
	}
	return frames, nil
}

// DataChannelFeedResult describes the outcome of feeding one DATA frame into DataChannelReassembler.
type DataChannelFeedResult struct {
	TransferID  [16]byte
	Message     []byte
	Complete    bool
	CreditGrant uint32
	Abort       *DataChannelAbortError
}

type dcTransfer struct {
	sha256     [32]byte
	total      uint32
	totalBytes uint64
	bytes      uint64
	parts      map[uint32][]byte
}

// DataChannelReassembler reassembles binary data-channel v2 DATA frames in
// bounded ephemeral RAM, enforces SHA-256 integrity, and computes receiver-driven
// CREDIT replenishment.
type DataChannelReassembler struct {
	mu             sync.Mutex
	opts           DataChannelOptions
	closed         bool
	transfers      map[[16]byte]*dcTransfer
	inFlightBytes  int
	inFlightFrames int
	maxFrames      int
	outstanding    uint32
	withheld       uint32
	abortedOrder   [][16]byte
	abortedSet     map[[16]byte]struct{}
}

// NewDataChannelReassembler returns a reassembler bounded by opts.
func NewDataChannelReassembler(opts DataChannelOptions) *DataChannelReassembler {
	opts = opts.WithDefaults()
	maxFrames := opts.MaxInFlightBytes / 1024
	if maxFrames < 4096 {
		maxFrames = 4096
	}
	return &DataChannelReassembler{
		opts:        opts,
		transfers:   make(map[[16]byte]*dcTransfer),
		maxFrames:   maxFrames,
		outstanding: opts.InitialCreditFrames,
		abortedSet:  make(map[[16]byte]struct{}),
	}
}

// InFlightBytes returns the aggregate buffered bytes across incomplete transfers.
func (r *DataChannelReassembler) InFlightBytes() int {
	if r == nil {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.inFlightBytes
}

// Clear closes the reassembler and zeroes all buffered partial transfers.
func (r *DataChannelReassembler) Clear() {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.closed = true
	for id, tr := range r.transfers {
		for _, p := range tr.parts {
			clear(p)
		}
		delete(r.transfers, id)
	}
	r.inFlightBytes = 0
	r.inFlightFrames = 0
	r.withheld = 0
	r.abortedOrder = nil
	r.abortedSet = nil
	r.mu.Unlock()
}

// Abort drops and zeroes an in-flight inbound transfer (e.g. on peer ABORT)
// and returns any newly grantable credits freed by releasing its buffer.
func (r *DataChannelReassembler) Abort(transferID [16]byte) uint32 {
	if r == nil {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return 0
	}
	r.dropTransferLocked(transferID)
	r.rememberAbortedLocked(transferID)
	return r.computeCreditGrantLocked()
}

func (r *DataChannelReassembler) dropTransferLocked(transferID [16]byte) {
	tr, ok := r.transfers[transferID]
	if !ok {
		return
	}
	for _, p := range tr.parts {
		clear(p)
	}
	r.inFlightBytes -= int(tr.bytes)
	r.inFlightFrames -= len(tr.parts)
	delete(r.transfers, transferID)
}

func (r *DataChannelReassembler) rememberAbortedLocked(transferID [16]byte) {
	var zero [16]byte
	if transferID == zero {
		return
	}
	if _, exists := r.abortedSet[transferID]; exists {
		return
	}
	if len(r.abortedOrder) >= maxRecentAbortedTransfers {
		oldest := r.abortedOrder[0]
		r.abortedOrder = r.abortedOrder[1:]
		delete(r.abortedSet, oldest)
	}
	r.abortedOrder = append(r.abortedOrder, transferID)
	r.abortedSet[transferID] = struct{}{}
}

func (r *DataChannelReassembler) computeCreditGrantLocked() uint32 {
	if r.closed || r.withheld == 0 {
		return 0
	}
	frameSize := r.opts.MaxFramePayloadBytes
	rem := r.opts.MaxInFlightBytes - r.inFlightBytes
	var freeFrames uint32
	if rem > 0 {
		if freeCount := uint64(rem / frameSize); freeCount > math.MaxUint32 {
			freeFrames = math.MaxUint32
		} else {
			freeFrames = uint32(freeCount)
		}
	}
	var frameHeadroom uint32
	if r.inFlightFrames < r.maxFrames {
		if head := uint64(r.maxFrames - r.inFlightFrames); head > math.MaxUint32 {
			frameHeadroom = math.MaxUint32
		} else {
			frameHeadroom = uint32(head)
		}
	}
	if freeFrames > frameHeadroom {
		freeFrames = frameHeadroom
	}
	if freeFrames == 0 && r.outstanding == 0 {
		// Prevent shared-window deadlock when concurrent incomplete transfers
		// saturate the buffer; Feed strictly enforces MaxInFlightBytes/maxFrames
		// and will abort the next overflowing frame to reclaim space.
		freeFrames = 1
	}
	if freeFrames <= r.outstanding || r.outstanding >= r.opts.InitialCreditFrames {
		return 0
	}
	avail := freeFrames - r.outstanding
	if avail > r.withheld {
		avail = r.withheld
	}
	if winRoom := r.opts.InitialCreditFrames - r.outstanding; avail > winRoom {
		avail = winRoom
	}
	if avail < r.opts.CreditBatchFrames && r.outstanding > 0 {
		return 0
	}
	r.withheld -= avail
	r.outstanding += avail
	return avail
}

// Feed ingests one decoded DATA frame. When complete and SHA-256 verified,
// res.Complete is true and res.Message holds the newly allocated message bytes.
func (r *DataChannelReassembler) Feed(frame DataFrame) (DataChannelFeedResult, error) {
	res := DataChannelFeedResult{TransferID: frame.TransferID}
	if r == nil || frame.Kind != DataFrameData || frame.Total == 0 || frame.Seq >= frame.Total ||
		frame.TotalBytes == 0 || len(frame.Payload) == 0 || len(frame.Payload) > DataChannelV2MaxPayloadBytes ||
		uint64(len(frame.Payload)) > frame.TotalBytes || uint64(frame.Total) > frame.TotalBytes {
		return res, ErrInvalidDataFrame
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return res, ErrDataChannelClosed
	}
	if r.outstanding > 0 {
		r.outstanding--
		r.withheld++
	}

	fail := func(code DataChannelAbortCode, err error, reason string) (DataChannelFeedResult, error) {
		r.dropTransferLocked(frame.TransferID)
		r.rememberAbortedLocked(frame.TransferID)
		res.Abort = &DataChannelAbortError{TransferID: frame.TransferID, Code: code, Reason: reason}
		res.CreditGrant = r.computeCreditGrantLocked()
		return res, err
	}

	if _, wasAborted := r.abortedSet[frame.TransferID]; wasAborted {
		res.CreditGrant = r.computeCreditGrantLocked()
		return res, ErrDataChannelAborted
	}
	if frame.TotalBytes > uint64(r.opts.MaxMessageBytes) {
		return fail(AbortMessageTooLarge, ErrDataMessageTooLarge, "message exceeds max size")
	}
	if frame.TotalBytes > uint64(r.opts.MaxInFlightBytes) {
		return fail(AbortBudgetExceeded, ErrDataBudgetExceeded, "message exceeds in-flight budget")
	}

	tr, exists := r.transfers[frame.TransferID]
	if !exists {
		if len(r.transfers) >= r.opts.MaxConcurrentTransfers {
			return fail(AbortTooManyTransfers, ErrDataTooManyTransfers, "too many concurrent transfers")
		}
		tr = &dcTransfer{
			sha256:     frame.SHA256,
			total:      frame.Total,
			totalBytes: frame.TotalBytes,
			parts:      make(map[uint32][]byte),
		}
		r.transfers[frame.TransferID] = tr
	} else if tr.total != frame.Total || tr.totalBytes != frame.TotalBytes || tr.sha256 != frame.SHA256 {
		return fail(AbortInvalidFrame, ErrInvalidDataFrame, "conflicting transfer metadata")
	}

	if existing, dup := tr.parts[frame.Seq]; dup {
		if !bytes.Equal(existing, frame.Payload) {
			return fail(AbortInvalidFrame, ErrInvalidDataFrame, "conflicting duplicate frame")
		}
		res.CreditGrant = r.computeCreditGrantLocked()
		return res, nil
	}

	newTrBytes := tr.bytes + uint64(len(frame.Payload))
	remainingFrames := uint64(tr.total) - uint64(len(tr.parts)+1)
	if newTrBytes > tr.totalBytes || (tr.totalBytes-newTrBytes) < remainingFrames {
		return fail(AbortInvalidFrame, ErrInvalidDataFrame, "frame length inconsistent with total bytes")
	}
	if r.inFlightFrames+1 > r.maxFrames || uint64(r.inFlightBytes)+uint64(len(frame.Payload)) > uint64(r.opts.MaxInFlightBytes) {
		return fail(AbortBudgetExceeded, ErrDataBudgetExceeded, "in-flight memory budget exceeded")
	}

	part := bytes.Clone(frame.Payload)
	tr.parts[frame.Seq] = part
	tr.bytes = newTrBytes
	r.inFlightBytes += len(part)
	r.inFlightFrames++

	if uint32(len(tr.parts)) < tr.total {
		res.CreditGrant = r.computeCreditGrantLocked()
		return res, nil
	}

	if tr.bytes != tr.totalBytes {
		return fail(AbortInvalidFrame, ErrInvalidDataFrame, "assembled length mismatch")
	}

	out := make([]byte, 0, int(tr.bytes))
	for i := uint32(0); i < tr.total; i++ {
		p := tr.parts[i]
		out = append(out, p...)
		clear(p)
	}
	r.inFlightBytes -= int(tr.bytes)
	r.inFlightFrames -= len(tr.parts)
	delete(r.transfers, frame.TransferID)

	sum := sha256.Sum256(out)
	if sum != tr.sha256 {
		clear(out)
		r.rememberAbortedLocked(frame.TransferID)
		res.Abort = &DataChannelAbortError{TransferID: frame.TransferID, Code: AbortDigestMismatch, Reason: "sha256 mismatch"}
		res.CreditGrant = r.computeCreditGrantLocked()
		return res, ErrDataDigestMismatch
	}

	res.Message = out
	res.Complete = true
	res.CreditGrant = r.computeCreditGrantLocked()
	return res, nil
}

// DataChannelSender enforces receiver-driven credit flow control across
// concurrent outbound transfers on a single call.
type DataChannelSender struct {
	mu      sync.Mutex
	opts    DataChannelOptions
	credits uint32
	closed  bool
	active  map[[16]byte]struct{}
	aborted map[[16]byte]*DataChannelAbortError
	waitCh  chan struct{}
}

// NewDataChannelSender constructs a sender initialized with opts.InitialCreditFrames.
func NewDataChannelSender(opts DataChannelOptions) *DataChannelSender {
	opts = opts.WithDefaults()
	return &DataChannelSender{
		opts:    opts,
		credits: opts.InitialCreditFrames,
		active:  make(map[[16]byte]struct{}),
		aborted: make(map[[16]byte]*DataChannelAbortError),
		waitCh:  make(chan struct{}),
	}
}

func (s *DataChannelSender) broadcastLocked() {
	close(s.waitCh)
	s.waitCh = make(chan struct{})
}

// Credits returns the current available frame credit window.
func (s *DataChannelSender) Credits() uint32 {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.credits
}

// GrantCredit adds frames to the sender window (saturating on uint32 overflow)
// and wakes any goroutines waiting for credit.
func (s *DataChannelSender) GrantCredit(frames uint32) {
	if s == nil || frames == 0 {
		return
	}
	s.mu.Lock()
	if !s.closed {
		if ^uint32(0)-s.credits < frames {
			s.credits = ^uint32(0)
		} else {
			s.credits += frames
		}
		s.broadcastLocked()
	}
	s.mu.Unlock()
}

// RegisterTransfer tracks transferID as an active outbound transfer so peer
// ABORT frames for it wake waiting callers.
func (s *DataChannelSender) RegisterTransfer(transferID [16]byte) error {
	if s == nil {
		return ErrDataChannelClosed
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrDataChannelClosed
	}
	s.active[transferID] = struct{}{}
	return nil
}

// UnregisterTransfer removes transferID and any pending abort error for it.
func (s *DataChannelSender) UnregisterTransfer(transferID [16]byte) {
	if s == nil {
		return
	}
	s.mu.Lock()
	delete(s.active, transferID)
	delete(s.aborted, transferID)
	s.mu.Unlock()
}

// AbortTransfer records an abort for an active outbound transfer and wakes waiters.
func (s *DataChannelSender) AbortTransfer(err *DataChannelAbortError) {
	if s == nil || err == nil {
		return
	}
	s.mu.Lock()
	if !s.closed {
		if _, ok := s.active[err.TransferID]; ok {
			s.aborted[err.TransferID] = err
			s.broadcastLocked()
		}
	}
	s.mu.Unlock()
}

// Close closes the sender and wakes all blocked AcquireCredit calls.
func (s *DataChannelSender) Close() {
	if s == nil {
		return
	}
	s.mu.Lock()
	if !s.closed {
		s.closed = true
		s.broadcastLocked()
	}
	s.mu.Unlock()
}

// AcquireCredit blocks until one frame credit is available, ctx expires,
// transferID is aborted by the peer, or the sender is closed.
func (s *DataChannelSender) AcquireCredit(ctx context.Context, transferID [16]byte) error {
	if s == nil {
		return ErrDataChannelClosed
	}
	for {
		s.mu.Lock()
		if err, ok := s.aborted[transferID]; ok {
			s.mu.Unlock()
			return err
		}
		if s.closed {
			s.mu.Unlock()
			return ErrDataChannelClosed
		}
		if s.credits > 0 {
			s.credits--
			s.mu.Unlock()
			return nil
		}
		ch := s.waitCh
		s.mu.Unlock()

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ch:
		}
	}
}

// Send frames payload into binary v2 DATA frames and calls emit for each frame
// after acquiring credit, clearing each encoded frame slice after emit returns.
func (s *DataChannelSender) Send(ctx context.Context, transferID [16]byte, payload []byte, emit func(ctx context.Context, frame []byte) error) error {
	if s == nil {
		return ErrDataChannelClosed
	}
	if len(payload) == 0 {
		return ErrInvalidDataFrame
	}
	if len(payload) > s.opts.MaxMessageBytes {
		return ErrDataMessageTooLarge
	}
	if err := s.RegisterTransfer(transferID); err != nil {
		return err
	}
	defer s.UnregisterTransfer(transferID)

	sum := sha256.Sum256(payload)
	chunkSize := s.opts.MaxFramePayloadBytes
	total := (len(payload) + chunkSize - 1) / chunkSize
	if total <= 0 || uint64(total) > math.MaxUint32 {
		return ErrDataMessageTooLarge
	}
	for i := 0; i < total; i++ {
		if err := s.AcquireCredit(ctx, transferID); err != nil {
			return err
		}
		start := i * chunkSize
		end := min(start+chunkSize, len(payload))
		frame, err := EncodeDataFrame(DataFrame{
			Kind:       DataFrameData,
			TransferID: transferID,
			SHA256:     sum,
			Seq:        uint32(i),
			Total:      uint32(total),
			TotalBytes: uint64(len(payload)),
			Payload:    payload[start:end],
		})
		if err != nil {
			return err
		}
		emitErr := emit(ctx, frame)
		clear(frame)
		if emitErr != nil {
			return emitErr
		}
	}
	return nil
}

type pendingAbort struct {
	transferID [16]byte
	code       DataChannelAbortCode
	reason     string
}

// callDataChannel binds a DataChannelSender, DataChannelReassembler, and a
// non-blocking async control loop (CREDIT/ABORT) to one liveCall.
type callDataChannel struct {
	call        string
	opts        DataChannelOptions
	sender      *DataChannelSender
	reassembler *DataChannelReassembler
	submitCtrl  func(frame []byte)

	ctrlMu        sync.Mutex
	closed        bool
	loopStarted   bool
	pendingCredit uint32
	pendingAborts []pendingAbort
	ctrlWake      chan struct{}
	done          chan struct{}
}

func newCallDataChannel(call string, opts DataChannelOptions, submitCtrl func(frame []byte)) *callDataChannel {
	opts = opts.WithDefaults()
	return &callDataChannel{
		call:        call,
		opts:        opts,
		sender:      NewDataChannelSender(opts),
		reassembler: NewDataChannelReassembler(opts),
		submitCtrl:  submitCtrl,
		ctrlWake:    make(chan struct{}, 1),
		done:        make(chan struct{}),
	}
}

func (dc *callDataChannel) close() {
	if dc == nil {
		return
	}
	dc.ctrlMu.Lock()
	already := dc.closed
	if !already {
		dc.closed = true
		dc.pendingCredit = 0
		dc.pendingAborts = nil
		close(dc.done)
	}
	dc.ctrlMu.Unlock()
	if !already {
		dc.sender.Close()
		dc.reassembler.Clear()
	}
}

func (dc *callDataChannel) wakeLoopLocked() {
	if !dc.loopStarted {
		dc.loopStarted = true
		go dc.ctrlLoop()
	}
	select {
	case dc.ctrlWake <- struct{}{}:
	default:
	}
}

func (dc *callDataChannel) queueCredit(frames uint32) {
	if dc == nil || frames == 0 {
		return
	}
	dc.ctrlMu.Lock()
	if !dc.closed {
		if ^uint32(0)-dc.pendingCredit < frames {
			dc.pendingCredit = ^uint32(0)
		} else {
			dc.pendingCredit += frames
		}
		dc.wakeLoopLocked()
	}
	dc.ctrlMu.Unlock()
}

func (dc *callDataChannel) queueAbort(transferID [16]byte, code DataChannelAbortCode, reason string) {
	if dc == nil || code == 0 {
		return
	}
	dc.ctrlMu.Lock()
	if !dc.closed {
		if len(dc.pendingAborts) < maxPendingAbortFrames {
			dc.pendingAborts = append(dc.pendingAborts, pendingAbort{
				transferID: transferID,
				code:       code,
				reason:     reason,
			})
		}
		dc.wakeLoopLocked()
	}
	dc.ctrlMu.Unlock()
}

func (dc *callDataChannel) ctrlLoop() {
	for {
		dc.ctrlMu.Lock()
		if dc.closed {
			dc.ctrlMu.Unlock()
			return
		}
		var aborts []pendingAbort
		if len(dc.pendingAborts) > 0 {
			aborts = dc.pendingAborts
			dc.pendingAborts = nil
		}
		credit := dc.pendingCredit
		dc.pendingCredit = 0
		dc.ctrlMu.Unlock()

		for _, ab := range aborts {
			select {
			case <-dc.done:
				return
			default:
			}
			if frame, err := EncodeAbortFrame(ab.transferID, ab.code, ab.reason); err == nil && dc.submitCtrl != nil {
				dc.submitCtrl(frame)
				clear(frame)
			}
		}
		if credit > 0 {
			select {
			case <-dc.done:
				return
			default:
			}
			if frame, err := EncodeCreditFrame(credit); err == nil && dc.submitCtrl != nil {
				dc.submitCtrl(frame)
				clear(frame)
			}
		}

		select {
		case <-dc.done:
			return
		case <-dc.ctrlWake:
		}
	}
}

func (p *Phone) submitDataChannelControl(call string, c *liveCall, dc *callDataChannel, frame []byte) {
	p.mu.Lock()
	submitFn := p.packetSubmit
	active := p.Connected() && p.calls[call] == c && c.dc == dc && (submitFn != nil || c.link != nil || p.remote != nil)
	p.mu.Unlock()
	if !active {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	go func() {
		select {
		case <-p.done:
			cancel()
		case <-ctx.Done():
		}
	}()
	if submitFn != nil {
		_, _ = submitFn(ctx, call, "agree", string(frame))
		return
	}
	_, _ = p.actOnChannel(ctx, call, "agree", string(frame), c, dc)
}
