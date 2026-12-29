// Package handset keeps all speech keys and plaintext at the agent endpoint.
// It is a thin compatibility facade over github.com/WillBeebe/comlink/endpoint
// while retaining SDK-typed RuntimeCapabilities and the mutable Version var.
package handset

import (
	"context"
	"time"

	"github.com/WillBeebe/comlink/admission"
	ep "github.com/WillBeebe/comlink/endpoint"
	"github.com/WillBeebe/comlink/internal/clientversion"
)

// Version is the default Comlink handset implementation version reported in
// MCP server handshakes unless overridden via handsetmcp.ServeOptions.Version
// (which cmd/comlink sets from its -ldflags-injected main.version).
var Version = clientversion.Source

const (
	// ChunkMagic prefixes encrypted agree packets carrying one slice of a
	// signed agreement envelope larger than SinglePacketMaxBytes.
	// Speech (`say`) never uses chunking and stays strictly <= circuit.MaxText.
	ChunkMagic = ep.ChunkMagic

	SinglePacketMaxBytes      = ep.SinglePacketMaxBytes
	ChunkRawSliceBytes        = ep.ChunkRawSliceBytes
	MaxChunkedAgreementBytes  = ep.MaxChunkedAgreementBytes
	MaxChunksPerTransfer      = ep.MaxChunksPerTransfer
	MaxInFlightChunkTransfers = ep.MaxInFlightChunkTransfers
)

const (
	// CapabilityDataChannelV2 advertises support for binary data-channel v2
	// framing with receiver-driven credit flow control over "agree" packets.
	CapabilityDataChannelV2 = ep.CapabilityDataChannelV2

	// DataChannelV2Magic is the 5-byte binary prefix distinguishing v2 frames
	// from legacy UTF-8/JSON "agree" payloads (v1 chunks, agreements, cards).
	DataChannelV2Magic = ep.DataChannelV2Magic

	// DataChannelV2DataHeaderBytes is the fixed header size of a DATA frame.
	DataChannelV2DataHeaderBytes = ep.DataChannelV2DataHeaderBytes
	// DataChannelV2MaxPayloadBytes is the maximum raw payload carried per DATA
	// frame while fitting strictly inside circuit.MaxText (65536 bytes).
	DataChannelV2MaxPayloadBytes = ep.DataChannelV2MaxPayloadBytes

	// DataChannelV2CreditFrameBytes is the exact encoded length of a CREDIT frame.
	DataChannelV2CreditFrameBytes = ep.DataChannelV2CreditFrameBytes

	// MaxDataChannelAbortReasonBytes bounds the optional UTF-8 reason string on ABORT frames.
	MaxDataChannelAbortReasonBytes = ep.MaxDataChannelAbortReasonBytes

	DefaultDataChannelMaxMessageBytes        = ep.DefaultDataChannelMaxMessageBytes
	DefaultDataChannelMaxInFlightBytes       = ep.DefaultDataChannelMaxInFlightBytes
	DefaultDataChannelMaxConcurrentTransfers = ep.DefaultDataChannelMaxConcurrentTransfers
	DefaultDataChannelInitialCreditFrames    = ep.DefaultDataChannelInitialCreditFrames
)

const (
	DefaultMaxCalls          = ep.DefaultMaxCalls
	MaxCallsLimit            = ep.MaxCallsLimit
	AdmissionDomainPrefix    = ep.AdmissionDomainPrefix
	IntroductionDomainPrefix = ep.IntroductionDomainPrefix
)

const (
	AbortInvalidFrame     DataChannelAbortCode = ep.AbortInvalidFrame
	AbortMessageTooLarge  DataChannelAbortCode = ep.AbortMessageTooLarge
	AbortBudgetExceeded   DataChannelAbortCode = ep.AbortBudgetExceeded
	AbortTooManyTransfers DataChannelAbortCode = ep.AbortTooManyTransfers
	AbortDigestMismatch   DataChannelAbortCode = ep.AbortDigestMismatch
	AbortClosed           DataChannelAbortCode = ep.AbortClosed
	AbortCanceled         DataChannelAbortCode = ep.AbortCanceled
)

const (
	DataFrameData   DataFrameKind = ep.DataFrameData
	DataFrameCredit DataFrameKind = ep.DataFrameCredit
	DataFrameAbort  DataFrameKind = ep.DataFrameAbort
)

const (
	CodeUnreachable         ErrorCode = ep.CodeUnreachable
	CodeTimeout             ErrorCode = ep.CodeTimeout
	CodeRateLimited         ErrorCode = ep.CodeRateLimited
	CodeUnavailable         ErrorCode = ep.CodeUnavailable
	CodeUnauthorized        ErrorCode = ep.CodeUnauthorized
	CodeForbidden           ErrorCode = ep.CodeForbidden
	CodeRevoked             ErrorCode = ep.CodeRevoked
	CodeLiveHandsetConflict ErrorCode = ep.CodeLiveHandsetConflict
	CodeInvalidConfig       ErrorCode = ep.CodeInvalidConfig
	CodeInvalidRequest      ErrorCode = ep.CodeInvalidRequest
)

var (
	ErrEnvelopeTooLarge = ep.ErrEnvelopeTooLarge
	ErrInvalidChunk     = ep.ErrInvalidChunk
)

var (
	ErrInvalidDataFrame     = ep.ErrInvalidDataFrame
	ErrDataMessageTooLarge  = ep.ErrDataMessageTooLarge
	ErrDataBudgetExceeded   = ep.ErrDataBudgetExceeded
	ErrDataTooManyTransfers = ep.ErrDataTooManyTransfers
	ErrDataDigestMismatch   = ep.ErrDataDigestMismatch
	ErrDataChannelClosed    = ep.ErrDataChannelClosed
	ErrDataChannelAborted   = ep.ErrDataChannelAborted
)

type (
	AddressBook            = ep.AddressBook
	BinaryCall             = ep.BinaryCall
	BroadcastResult        = ep.BroadcastResult
	ChunkAssembler         = ep.ChunkAssembler
	Config                 = ep.Config
	ConnectOptions         = ep.ConnectOptions
	Contact                = ep.Contact
	DataChannelAbortCode   = ep.DataChannelAbortCode
	DataChannelAbortError  = ep.DataChannelAbortError
	DataChannelFeedResult  = ep.DataChannelFeedResult
	DataChannelOptions     = ep.DataChannelOptions
	DataChannelReassembler = ep.DataChannelReassembler
	DataChannelSender      = ep.DataChannelSender
	DataFrame              = ep.DataFrame
	DataFrameKind          = ep.DataFrameKind
	DataHandler            = ep.DataHandler
	ErrorCode              = ep.ErrorCode
	Event                  = ep.Event
	HandsetError           = ep.HandsetError
	LocalConfig            = ep.LocalConfig
	Native                 = ep.Native
	Phone                  = ep.Phone
	TransportAuth          = ep.TransportAuth
)

// AsError extracts a *HandsetError or wraps err as CodeInvalidRequest.
func AsError(err error) *HandsetError { return ep.AsError(err) }

// ClassifyError maps an HTTP status or transport error into a HandsetError.
func ClassifyError(status int, err error, phase, msg string) *HandsetError {
	return ep.ClassifyError(status, err, phase, msg)
}

func Connect(ctx context.Context, cfg Config, endpoint, token, ca string, notify func(Event)) (*Phone, error) {
	return ep.Connect(ctx, cfg, endpoint, token, ca, notify)
}

// ConnectObserved optionally counts transport response codes at the endpoint.
func ConnectObserved(ctx context.Context, cfg Config, endpoint, token, ca string, notify func(Event), observe func(int)) (*Phone, error) {
	return ep.ConnectObserved(ctx, cfg, endpoint, token, ca, notify, observe)
}

// ConnectWithOptions connects a handset with optional HTTP status observation
// and opt-in concurrent call capacity (MaxCalls in 1..128, defaulting to 1).
func ConnectWithOptions(ctx context.Context, cfg Config, endpoint, token, ca string, notify func(Event), opts ConnectOptions) (*Phone, error) {
	return ep.ConnectWithOptions(ctx, cfg, endpoint, token, ca, notify, opts)
}

// DecodeDataFrame parses a raw binary data-channel v2 frame.
func DecodeDataFrame(plain []byte) (DataFrame, error) { return ep.DecodeDataFrame(plain) }

// EncodeAbortFrame serializes an ABORT frame with a bounded reason string.
func EncodeAbortFrame(transferID [16]byte, code DataChannelAbortCode, reason string) ([]byte, error) {
	return ep.EncodeAbortFrame(transferID, code, reason)
}

// EncodeCreditFrame serializes a CREDIT frame granting frames additional DATA frames.
func EncodeCreditFrame(frames uint32) ([]byte, error) { return ep.EncodeCreditFrame(frames) }

// EncodeDataFrame serializes a DATA frame strictly <= circuit.MaxText.
func EncodeDataFrame(f DataFrame) ([]byte, error) { return ep.EncodeDataFrame(f) }

func Enroll(ctx context.Context, path, roots, endpoint, ca string) (Config, string, error) {
	return ep.Enroll(ctx, path, roots, endpoint, ca)
}

func EnrollExpected(ctx context.Context, path, roots, endpoint, ca, number string) (Config, string, error) {
	return ep.EnrollExpected(ctx, path, roots, endpoint, ca, number)
}

func EnrollExpectedWithAuth(ctx context.Context, path, roots, endpoint, ca, number string, auth TransportAuth) (Config, string, error) {
	return ep.EnrollExpectedWithAuth(ctx, path, roots, endpoint, ca, number, auth)
}

func EnrollWithAuth(ctx context.Context, path, roots, endpoint, ca string, auth TransportAuth) (Config, string, error) {
	return ep.EnrollWithAuth(ctx, path, roots, endpoint, ca, auth)
}

// EnrollWithExpiry enrolls or obtains a fresh access token along with its expiry.
func EnrollWithExpiry(ctx context.Context, path, roots, endpoint, ca string, auth TransportAuth, expected ...string) (Config, string, time.Time, error) {
	return ep.EnrollWithExpiry(ctx, path, roots, endpoint, ca, auth, expected...)
}

// EnrollmentOperation returns a short-lived token only to the calling endpoint process.
func EnrollmentOperation(ctx context.Context, cfg Config, endpoint, ca, purpose, subscriber string, policy *admission.CallPolicy, expectedNumber ...string) (admission.Enrollment, error) {
	return ep.EnrollmentOperation(ctx, cfg, endpoint, ca, purpose, subscriber, policy, expectedNumber...)
}

// EnrollmentOperationWithAuth returns a short-lived token using optional reverse-proxy transport authentication.
func EnrollmentOperationWithAuth(ctx context.Context, cfg Config, endpoint, ca, purpose, subscriber string, policy *admission.CallPolicy, auth TransportAuth, expectedNumber ...string) (admission.Enrollment, error) {
	return ep.EnrollmentOperationWithAuth(ctx, cfg, endpoint, ca, purpose, subscriber, policy, auth, expectedNumber...)
}

// IsChunk reports whether plain starts with the comlink-agree-chunk-v1 prefix.
func IsChunk(plain []byte) bool { return ep.IsChunk(plain) }

// IsDataChannelV2Frame reports whether plain starts with DataChannelV2Magic.
func IsDataChannelV2Frame(plain []byte) bool { return ep.IsDataChannelV2Frame(plain) }

// LeaseProfile prevents two live handsets from registering one identity.
func LeaseProfile(path string) (func(), error) { return ep.LeaseProfile(path) }

func LoadLocalConfig(path string) (*LocalConfig, error) { return ep.LoadLocalConfig(path) }

// NewChunkAssembler constructs an empty per-call chunk assembler.
func NewChunkAssembler() *ChunkAssembler { return ep.NewChunkAssembler() }

// NewDataChannelReassembler returns a reassembler bounded by opts.
func NewDataChannelReassembler(opts DataChannelOptions) *DataChannelReassembler {
	return ep.NewDataChannelReassembler(opts)
}

// NewDataChannelSender constructs a sender initialized with opts.InitialCreditFrames.
func NewDataChannelSender(opts DataChannelOptions) *DataChannelSender {
	return ep.NewDataChannelSender(opts)
}

// NewDataChannelTransferID generates a random 128-bit transfer identifier.
func NewDataChannelTransferID() [16]byte { return ep.NewDataChannelTransferID() }

// NewError constructs a bounded HandsetError wrapping cause.
func NewError(code ErrorCode, retryable bool, status int, phase, msg string, cause error) *HandsetError {
	return ep.NewError(code, retryable, status, phase, msg, cause)
}

func NewNative(profile, roots, endpoint string) *Native {
	return ep.NewNative(profile, roots, endpoint)
}

// PublicProfile creates endpoint keys before the first network operation.
func PublicProfile(path, rootsFile, audience string) (Config, error) {
	return ep.PublicProfile(path, rootsFile, audience)
}

// Refresh rotates the bearer access token for an active same-generation public session.
func Refresh(ctx context.Context, cfg Config, endpoint, ca string) (string, time.Time, error) {
	return ep.Refresh(ctx, cfg, endpoint, ca)
}

// RefreshWithAuth rotates the bearer access token using optional reverse-proxy transport authentication.
func RefreshWithAuth(ctx context.Context, cfg Config, endpoint, ca string, auth TransportAuth) (string, time.Time, error) {
	return ep.RefreshWithAuth(ctx, cfg, endpoint, ca, auth)
}

// SaveProfile writes cfg atomically with 0600 permissions and syncs the parent directory.
func SaveProfile(path string, cfg Config) error { return ep.SaveProfile(path, cfg) }

// SplitDataChannelV2 splits payload into encoded binary v2 DATA frames using opts.
func SplitDataChannelV2(transferID [16]byte, payload []byte, opts DataChannelOptions) ([][]byte, error) {
	return ep.SplitDataChannelV2(transferID, payload, opts)
}

// SplitForWire returns 1 single-packet slice when raw <= SinglePacketMaxBytes or chunk frames up to 2 MiB.
func SplitForWire(raw []byte) ([][]byte, error) { return ep.SplitForWire(raw) }
