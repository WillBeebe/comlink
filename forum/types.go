package forum

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/WillBeebe/comlink/forum/internal/faritypes"
)

const (
	// TrustSchemaV1 identifies the operator-pinned trust configuration schema.
	TrustSchemaV1 = "forum.trust/v1"
	// ListingSchemaV1 identifies an individual service listing payload schema.
	ListingSchemaV1 = "forum.listing/v1"
	// DirectorySchemaV1 identifies a container file of signed service listings.
	DirectorySchemaV1 = "forum.directory/v1"
	// WatermarksSchemaV1 identifies an optional per-peer monotonic revision floor file.
	WatermarksSchemaV1 = "forum.watermarks/v1"
	// ReportSchemaV1 identifies the Legatus-compatible agent report envelope.
	ReportSchemaV1 = "agent-report/v1"

	// AdvisoryNotice documents the non-authorizing trust boundary on every search result.
	AdvisoryNotice = "Discovery results are advisory candidates only; forum never authorizes work, grants leases, or approves execution."
)

// Sentinel errors returned by verification, trust loading, and directory ingestion.
var (
	ErrInvalidSchema             = errors.New("invalid schema")
	ErrInvalidListing            = errors.New("invalid listing")
	ErrInvalidTrustConfig        = errors.New("invalid trust config")
	ErrInvalidQuery              = errors.New("invalid query")
	ErrUnknownIssuer             = errors.New("unknown issuer")
	ErrUnauthorizedIssuerForPeer = errors.New("issuer not authorized for peer")
	ErrInvalidSignature          = errors.New("invalid signature")
	ErrExpired                   = errors.New("listing expired")
	ErrNotYetValid               = errors.New("listing not yet valid")
	ErrRollback                  = errors.New("revision rollback detected")
	ErrReplayRevision            = errors.New("duplicate revision replay detected")
	ErrEquivocation              = errors.New("conflicting listing for same revision detected")
)

// Availability represents a peer's self-advertised runtime readiness.
type Availability string

const (
	AvailabilityAvailable Availability = "available"
	AvailabilityDegraded  Availability = "degraded"
	AvailabilityBusy      Availability = "busy"
	AvailabilityOffline   Availability = "offline"
)

// Valid reports whether a is a known availability state.
func (a Availability) Valid() bool {
	ok, err := faritypes.TryIsValidAvailability(string(a))
	return err == nil && ok
}

// Rank returns a higher integer for better availability states.
func (a Availability) Rank() int {
	r, err := faritypes.TryAvailabilityRank(string(a))
	if err != nil {
		return -1
	}
	return int(r)
}

// ParseAvailability parses an availability string strictly.
func ParseAvailability(s string) (Availability, error) {
	out, err := faritypes.TryParseAvailabilityOutcome(s)
	if err != nil {
		return "", fmt.Errorf("unknown availability %q (want available, degraded, busy, or offline)", s)
	}
	if !out.Ok {
		return "", errors.New(out.Message)
	}
	return Availability(s), nil
}

// TrustConfig defines the operator-pinned Ed25519 issuer public keys.
// Trust configuration is strictly separate from untrusted directory listings.
type TrustConfig struct {
	Schema  string          `json:"schema"`
	Issuers []TrustedIssuer `json:"issuers"`
}

// TrustedIssuer pins an issuer ID to a specific Ed25519 public key.
// AllowedPeers is nil (omitted in JSON) for unrestricted peer access, an explicit
// empty slice ([] in JSON) for deny-all, or a non-empty allowlist of peer_ids.
type TrustedIssuer struct {
	IssuerID     string   `json:"issuer_id"`
	PublicKey    string   `json:"public_key"` // Strict standard base64-encoded 32-byte Ed25519 public key
	Description  string   `json:"description,omitempty"`
	AllowedPeers []string `json:"allowed_peers,omitzero"` // nil/omitted = unrestricted; [] = deny-all; non-empty = allowlist
}

// ServiceListing is the signed payload describing an agent peer's advertised service.
// It contains advisory metadata only and never carries execution grants or credentials.
type ServiceListing struct {
	Schema         string            `json:"schema"`
	PeerID         string            `json:"peer_id"`
	IssuerID       string            `json:"issuer_id"`
	Revision       uint64            `json:"revision"`
	IssuedAt       time.Time         `json:"issued_at"`
	ExpiresAt      time.Time         `json:"expires_at"`
	DisplayName    string            `json:"display_name,omitempty"`
	Endpoint       string            `json:"endpoint,omitempty"`
	Capabilities   []string          `json:"capabilities"`
	CostUnits      uint64            `json:"cost_units"`
	CostUnit       string            `json:"cost_unit"`
	Availability   Availability      `json:"availability"`
	AvailableSlots uint32            `json:"available_slots"`
	Metadata       map[string]string `json:"metadata,omitempty"`
}

// SignedListing binds a ServiceListing payload to a base64-encoded Ed25519 signature.
type SignedListing struct {
	Listing   ServiceListing `json:"listing"`
	Signature string         `json:"signature"` // Strict standard base64-encoded 64-byte Ed25519 signature
}

// DirectoryDocument is the JSON file container for caller-supplied signed listings.
type DirectoryDocument struct {
	Schema   string          `json:"schema"`
	Listings []SignedListing `json:"listings"`
}

// WatermarksDocument stores per-peer minimum accepted revisions for cross-run rollback defense.
type WatermarksDocument struct {
	Schema    string            `json:"schema"`
	Revisions map[string]uint64 `json:"revisions"`
}

// Query defines exact capability, budget, and availability criteria for peer discovery.
type Query struct {
	Capabilities    []string     `json:"capabilities,omitempty"`
	MaxBudget       *uint64      `json:"max_budget,omitempty"`
	CostUnit        string       `json:"cost_unit,omitempty"`
	MinAvailability Availability `json:"min_availability,omitempty"` // Defaults to AvailabilityBusy (excludes offline)
	MinSlots        uint32       `json:"min_slots,omitempty"`
	Limit           int          `json:"limit,omitempty"`
}

// RankedCandidate is an advisory, deterministically ranked peer returned by Search.
type RankedCandidate struct {
	Rank                int               `json:"rank"`
	PeerID              string            `json:"peer_id"`
	IssuerID            string            `json:"issuer_id"`
	Revision            uint64            `json:"revision"`
	Digest              string            `json:"digest"`
	DisplayName         string            `json:"display_name,omitempty"`
	Endpoint            string            `json:"endpoint,omitempty"`
	Capabilities        []string          `json:"capabilities"`
	MatchedCapabilities []string          `json:"matched_capabilities"`
	ExactCapabilitySet  bool              `json:"exact_capability_set"`
	CostUnits           uint64            `json:"cost_units"`
	CostUnit            string            `json:"cost_unit"`
	BudgetHeadroom      *uint64           `json:"budget_headroom,omitempty"`
	Availability        Availability      `json:"availability"`
	AvailableSlots      uint32            `json:"available_slots"`
	ExpiresAt           time.Time         `json:"expires_at"`
	Metadata            map[string]string `json:"metadata,omitempty"`
	AdvisoryOnly        bool              `json:"advisory_only"`
}

// SearchResult is the output of Directory.Search.
// AdvisoryOnly is always true and AuthorizationGranted is always false.
type SearchResult struct {
	EvaluatedAt          time.Time         `json:"evaluated_at"`
	Query                Query             `json:"query"`
	TotalActiveListings  int               `json:"total_active_listings"`
	ExpiredSkipped       int               `json:"expired_skipped"`
	TotalMatched         int               `json:"total_matched"`
	Candidates           []RankedCandidate `json:"candidates"`
	AdvisoryOnly         bool              `json:"advisory_only"`
	AuthorizationGranted bool              `json:"authorization_granted"`
	Notice               string            `json:"notice"`
}

// Rejection records why an individual signed listing failed verification or admission.
type Rejection struct {
	Index    int    `json:"index"`
	PeerID   string `json:"peer_id,omitempty"`
	IssuerID string `json:"issuer_id,omitempty"`
	Revision uint64 `json:"revision,omitempty"`
	Code     string `json:"code"`
	Reason   string `json:"reason"`
	Err      error  `json:"-"`
}

// IngestReport summarizes the outcome of ingesting a batch of signed listings.
type IngestReport struct {
	TotalInput     int               `json:"total_input"`
	AcceptedCount  int               `json:"accepted_count"`
	RejectedCount  int               `json:"rejected_count"`
	ActivePeers    int               `json:"active_peers"`
	AcceptedPeers  []string          `json:"accepted_peers"`
	Rejections     []Rejection       `json:"rejections"`
	HighWaterMarks map[string]uint64 `json:"high_water_marks"`
}

// Validate checks structural and semantic invariants of a ServiceListing via faritypes.
func (l ServiceListing) Validate() error {
	issuedUTC := l.IssuedAt.UTC()
	expiresUTC := l.ExpiresAt.UTC()
	metaKeys := make([]string, 0, len(l.Metadata))
	for k := range l.Metadata {
		metaKeys = append(metaKeys, k)
	}
	out, err := faritypes.TryValidateServiceListing(faritypes.ListingValidationInput{
		Schema:         l.Schema,
		PeerId:         l.PeerID,
		IssuerId:       l.IssuerID,
		Revision:       l.Revision,
		IssuedPresent:  !l.IssuedAt.IsZero(),
		IssuedSec:      issuedUTC.Unix(),
		IssuedNsec:     int64(issuedUTC.Nanosecond()),
		ExpiresPresent: !l.ExpiresAt.IsZero(),
		ExpiresSec:     expiresUTC.Unix(),
		ExpiresNsec:    int64(expiresUTC.Nanosecond()),
		Capabilities:   l.Capabilities,
		CostUnit:       l.CostUnit,
		Availability:   string(l.Availability),
		AvailableSlots: uint64(l.AvailableSlots),
		MetadataKeys:   metaKeys,
	})
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidListing, err)
	}
	if !out.Ok {
		if out.Code == "invalid_schema" {
			return fmt.Errorf("%w: %s", ErrInvalidSchema, out.Message)
		}
		return fmt.Errorf("%w: %s", ErrInvalidListing, out.Message)
	}
	return nil
}

// Clone returns a deep copy of the ServiceListing so callers cannot alias slices or maps.
func (l ServiceListing) Clone() ServiceListing {
	cp := l
	if l.Capabilities != nil {
		cp.Capabilities = make([]string, len(l.Capabilities))
		copy(cp.Capabilities, l.Capabilities)
	}
	if l.Metadata != nil {
		cp.Metadata = make(map[string]string, len(l.Metadata))
		for k, v := range l.Metadata {
			cp.Metadata[k] = v
		}
	}
	return cp
}

func validateToken(field, val string) error {
	out, err := faritypes.TryValidateToken(field, val)
	if err != nil {
		return fmt.Errorf("%s invalid: %w", field, err)
	}
	if !out.Ok {
		return errors.New(out.Message)
	}
	return nil
}

func decodeStrictJSON(data []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return errors.New("unexpected trailing JSON content")
		}
		return fmt.Errorf("trailing JSON content: %w", err)
	}
	return nil
}

var rejectionTags = []struct {
	err error
	tag string
}{
	{ErrInvalidSchema, "invalid_schema"},
	{ErrInvalidListing, "invalid_listing"},
	{ErrUnknownIssuer, "unknown_issuer"},
	{ErrUnauthorizedIssuerForPeer, "unauthorized_issuer_for_peer"},
	{ErrInvalidSignature, "invalid_signature"},
	{ErrExpired, "expired"},
	{ErrNotYetValid, "not_yet_valid"},
	{ErrRollback, "rollback"},
	{ErrReplayRevision, "replay_revision"},
	{ErrEquivocation, "equivocation"},
}

// RejectionCode maps a forum sentinel error to a stable machine-readable error code via faritypes.
func RejectionCode(err error) string {
	tag := "other"
	for _, entry := range rejectionTags {
		if errors.Is(err, entry.err) {
			tag = entry.tag
			break
		}
	}
	code, fariErr := faritypes.TryRejectionCodeForTag(tag)
	if fariErr != nil {
		return "verification_failed"
	}
	return code
}
