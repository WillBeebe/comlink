package forum

import (
	"crypto/ed25519"
	"fmt"
	"os"
	"slices"

	"github.com/WillBeebe/comlink/forum/internal/faritrust"
)

type compiledIssuer struct {
	issuerID  string
	publicKey ed25519.PublicKey
}

// TrustStore holds validated, immutable operator-pinned Ed25519 issuer keys
// and delegates issuer/peer permission checks to faritrust.
type TrustStore struct {
	issuers     map[string]compiledIssuer
	fariIssuers []faritrust.TrustedIssuerInput
}

// NewTrustStore validates cfg via faritrust and compiles an immutable TrustStore.
func NewTrustStore(cfg TrustConfig) (*TrustStore, error) {
	fariIssuers := make([]faritrust.TrustedIssuerInput, len(cfg.Issuers))
	issuers := make(map[string]compiledIssuer, len(cfg.Issuers))
	for i, iss := range cfg.Issuers {
		pub, err := DecodePublicKey(iss.PublicKey)
		keyErr := ""
		if err != nil {
			keyErr = err.Error()
		}
		fariIssuers[i] = faritrust.TrustedIssuerInput{
			IssuerId:        iss.IssuerID,
			KeyValid:        err == nil,
			KeyError:        keyErr,
			HasAllowedPeers: iss.AllowedPeers != nil,
			AllowedPeers:    slices.Clone(iss.AllowedPeers),
			Description:     iss.Description,
		}
		if err == nil {
			issuers[iss.IssuerID] = compiledIssuer{issuerID: iss.IssuerID, publicKey: pub}
		}
	}

	valOut, err := faritrust.TryValidateTrustConfig(faritrust.TrustConfigInput{
		Schema:  cfg.Schema,
		Issuers: fariIssuers,
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidTrustConfig, err)
	}
	if !valOut.Ok {
		if valOut.Code == "invalid_schema" {
			return nil, fmt.Errorf("%w: %w: %s", ErrInvalidTrustConfig, ErrInvalidSchema, valOut.Message)
		}
		return nil, fmt.Errorf("%w: %s", ErrInvalidTrustConfig, valOut.Message)
	}

	return &TrustStore{issuers: issuers, fariIssuers: fariIssuers}, nil
}

// ParseTrustConfig strictly decodes a TrustConfig JSON payload.
func ParseTrustConfig(data []byte) (TrustConfig, error) {
	var cfg TrustConfig
	if err := decodeStrictJSON(data, &cfg); err != nil {
		return TrustConfig{}, fmt.Errorf("%w: %v", ErrInvalidTrustConfig, err)
	}
	return cfg, nil
}

// LoadTrustConfig reads, parses, and validates an operator trust configuration file.
func LoadTrustConfig(path string) (*TrustStore, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read trust config %q: %w", path, err)
	}
	cfg, err := ParseTrustConfig(data)
	if err != nil {
		return nil, err
	}
	return NewTrustStore(cfg)
}

// VerifySignedListing validates sl against operator-pinned issuer keys and peer allowlists via faritrust.
func (ts *TrustStore) VerifySignedListing(sl SignedListing) error {
	if ts == nil {
		auth, _ := faritrust.TryEvaluateIssuerAuthorization(false, nil, sl.Listing.IssuerID, sl.Listing.PeerID)
		return fmt.Errorf("%w: %s", ErrInvalidTrustConfig, auth.Message)
	}
	if err := sl.Listing.Validate(); err != nil {
		return err
	}
	auth, err := faritrust.TryEvaluateIssuerAuthorization(true, ts.fariIssuers, sl.Listing.IssuerID, sl.Listing.PeerID)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidListing, err)
	}
	if !auth.Authorized {
		switch auth.Code {
		case "unknown_issuer":
			return fmt.Errorf("%w: %s", ErrUnknownIssuer, auth.Message)
		case "unauthorized_issuer_for_peer":
			return fmt.Errorf("%w: %s", ErrUnauthorizedIssuerForPeer, auth.Message)
		default:
			return fmt.Errorf("%w: %s", ErrInvalidTrustConfig, auth.Message)
		}
	}
	return VerifyListingSignature(sl, ts.issuers[sl.Listing.IssuerID].publicKey)
}

// IssuerCount returns the number of pinned issuers in the TrustStore.
func (ts *TrustStore) IssuerCount() int {
	if ts == nil {
		return 0
	}
	return len(ts.issuers)
}

// IssuerIDs returns all pinned issuer IDs sorted lexicographically via faritrust.
func (ts *TrustStore) IssuerIDs() []string {
	if ts == nil {
		return nil
	}
	ids, err := faritrust.TrySortedIssuerIds(ts.fariIssuers)
	if err != nil {
		return nil
	}
	return ids
}
