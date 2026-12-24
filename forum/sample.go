package forum

import (
	"crypto/ed25519"
	"crypto/sha256"
	"fmt"
	"time"

	"github.com/WillBeebe/comlink/forum/internal/farisample"
)

// SampleDataset contains a clean, valid operator trust configuration and a
// signed directory document suitable for CLI verification and search examples.
// No private keys are persisted in SampleDataset.
type SampleDataset struct {
	ReferenceTime time.Time         `json:"reference_time"`
	Trust         TrustConfig       `json:"trust"`
	Directory     DirectoryDocument `json:"directory"`
}

// BuildSampleDataset generates a valid sample trust configuration and signed
// directory from the Fari 5 farisample blueprint.
//
// When deterministic is true, ephemeral test-only Ed25519 keys are derived from
// fixed labels so examples and demos are 100% reproducible offline; when false,
// fresh keys are generated via crypto/rand. Private keys are never returned.
func BuildSampleDataset(now time.Time, deterministic bool) (SampleDataset, error) {
	nowUTC := now.UTC()
	spec, err := farisample.TryBuildSampleDatasetSpec(nowUTC.Unix(), int64(nowUTC.Nanosecond()))
	if err != nil {
		return SampleDataset{}, fmt.Errorf("build sample dataset spec: %w", err)
	}

	privByLabel := make(map[string]ed25519.PrivateKey, len(spec.Issuers))
	issuers := make([]TrustedIssuer, len(spec.Issuers))
	for i, iss := range spec.Issuers {
		pub, priv, err := sampleKeypair(iss.KeyLabel, deterministic)
		if err != nil {
			return SampleDataset{}, err
		}
		privByLabel[iss.KeyLabel] = priv
		var allowed []string
		if iss.HasAllowedPeers {
			allowed = append([]string{}, iss.AllowedPeers...)
		}
		issuers[i] = TrustedIssuer{
			IssuerID:     iss.IssuerId,
			PublicKey:    EncodePublicKey(pub),
			Description:  iss.Description,
			AllowedPeers: allowed,
		}
	}

	signed := make([]SignedListing, 0, len(spec.Listings))
	for _, item := range spec.Listings {
		priv, ok := privByLabel[item.KeyLabel]
		if !ok {
			return SampleDataset{}, fmt.Errorf("unknown sample key label %q", item.KeyLabel)
		}
		meta := make(map[string]string, len(item.Metadata))
		for _, pair := range item.Metadata {
			meta[pair.Key] = pair.Value
		}
		listing := ServiceListing{
			Schema:         item.Schema,
			PeerID:         item.PeerId,
			IssuerID:       item.IssuerId,
			Revision:       item.Revision,
			IssuedAt:       time.Unix(item.IssuedSec, item.IssuedNsec).UTC(),
			ExpiresAt:      time.Unix(item.ExpiresSec, item.ExpiresNsec).UTC(),
			DisplayName:    item.DisplayName,
			Endpoint:       item.Endpoint,
			Capabilities:   append([]string(nil), item.Capabilities...),
			CostUnits:      item.CostUnits,
			CostUnit:       item.CostUnit,
			Availability:   Availability(item.Availability),
			AvailableSlots: uint32(item.AvailableSlots),
			Metadata:       meta,
		}
		sl, err := SignListing(listing, priv)
		if err != nil {
			return SampleDataset{}, fmt.Errorf("sign sample listing %q: %w", item.PeerId, err)
		}
		signed = append(signed, sl)
	}

	return SampleDataset{
		ReferenceTime: nowUTC,
		Trust:         TrustConfig{Schema: spec.TrustSchema, Issuers: issuers},
		Directory:     DirectoryDocument{Schema: spec.DirectorySchema, Listings: signed},
	}, nil
}

func sampleKeypair(label string, deterministic bool) (ed25519.PublicKey, ed25519.PrivateKey, error) {
	if !deterministic {
		return GenerateKeypair()
	}
	seed := sha256.Sum256([]byte(label))
	priv := ed25519.NewKeyFromSeed(seed[:])
	pub := priv.Public().(ed25519.PublicKey)
	return pub, priv, nil
}
