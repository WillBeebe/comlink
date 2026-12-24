package forum

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"slices"
	"time"
)

const listingDomainSeparator = "forum.listing.v1\x00"

// GenerateKeypair generates a fresh Ed25519 keypair using crypto/rand.
func GenerateKeypair() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ed25519.GenerateKey(rand.Reader)
}

// EncodePublicKey encodes an Ed25519 public key using standard base64.
func EncodePublicKey(pub ed25519.PublicKey) string {
	return base64.StdEncoding.EncodeToString(pub)
}

// DecodePublicKey strictly decodes a base64-encoded 32-byte Ed25519 public key.
func DecodePublicKey(encoded string) (ed25519.PublicKey, error) {
	raw, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("invalid base64 public key: %w", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid Ed25519 public key length: got %d, want %d", len(raw), ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(raw), nil
}

// EncodePrivateKey encodes an Ed25519 private key using standard base64.
func EncodePrivateKey(priv ed25519.PrivateKey) string {
	return base64.StdEncoding.EncodeToString(priv)
}

// DecodePrivateKey strictly decodes a base64-encoded 64-byte Ed25519 private key.
func DecodePrivateKey(encoded string) (ed25519.PrivateKey, error) {
	raw, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("invalid base64 private key: %w", err)
	}
	if len(raw) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("invalid Ed25519 private key length: got %d, want %d", len(raw), ed25519.PrivateKeySize)
	}
	return ed25519.PrivateKey(raw), nil
}

// PublicKeyFingerprint returns a short SHA-256 hex fingerprint of an Ed25519 public key.
func PublicKeyFingerprint(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

// CanonicalBytes produces the domain-separated, length-prefixed canonical byte
// representation of a ServiceListing for Ed25519 signing and digesting.
// Every field in ServiceListing is covered without ambiguity.
func CanonicalBytes(l ServiceListing) []byte {
	var buf bytes.Buffer
	buf.WriteString(listingDomainSeparator)

	writeLenString(&buf, l.Schema)
	writeLenString(&buf, l.PeerID)
	writeLenString(&buf, l.IssuerID)
	writeUint64(&buf, l.Revision)
	writeLenString(&buf, l.IssuedAt.UTC().Format(time.RFC3339Nano))
	writeLenString(&buf, l.ExpiresAt.UTC().Format(time.RFC3339Nano))
	writeLenString(&buf, l.DisplayName)
	writeLenString(&buf, l.Endpoint)

	writeUint32(&buf, uint32(len(l.Capabilities)))
	for _, capName := range l.Capabilities {
		writeLenString(&buf, capName)
	}

	writeUint64(&buf, l.CostUnits)
	writeLenString(&buf, l.CostUnit)
	writeLenString(&buf, string(l.Availability))
	writeUint32(&buf, l.AvailableSlots)

	writeUint32(&buf, uint32(len(l.Metadata)))
	if len(l.Metadata) > 0 {
		keys := make([]string, 0, len(l.Metadata))
		for k := range l.Metadata {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			writeLenString(&buf, k)
			writeLenString(&buf, l.Metadata[k])
		}
	}

	return buf.Bytes()
}

// ListingDigest returns the lowercase hex SHA-256 digest of a listing's canonical bytes.
func ListingDigest(l ServiceListing) string {
	sum := sha256.Sum256(CanonicalBytes(l))
	return hex.EncodeToString(sum[:])
}

// SignListing validates l and signs its canonical bytes using priv.
func SignListing(l ServiceListing, priv ed25519.PrivateKey) (SignedListing, error) {
	if err := l.Validate(); err != nil {
		return SignedListing{}, err
	}
	if len(priv) != ed25519.PrivateKeySize {
		return SignedListing{}, fmt.Errorf("%w: invalid private key length %d", ErrInvalidSignature, len(priv))
	}
	normalized := l.Clone()
	normalized.IssuedAt = normalized.IssuedAt.UTC()
	normalized.ExpiresAt = normalized.ExpiresAt.UTC()

	sig := ed25519.Sign(priv, CanonicalBytes(normalized))
	return SignedListing{
		Listing:   normalized,
		Signature: base64.StdEncoding.EncodeToString(sig),
	}, nil
}

// VerifyListingSignature validates sl.Listing and verifies sl.Signature against pub.
func VerifyListingSignature(sl SignedListing, pub ed25519.PublicKey) error {
	if err := sl.Listing.Validate(); err != nil {
		return err
	}
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: invalid public key length %d", ErrInvalidSignature, len(pub))
	}
	if sl.Signature == "" {
		return fmt.Errorf("%w: empty signature", ErrInvalidSignature)
	}
	sigBytes, err := base64.StdEncoding.Strict().DecodeString(sl.Signature)
	if err != nil {
		return fmt.Errorf("%w: malformed base64 signature: %v", ErrInvalidSignature, err)
	}
	if len(sigBytes) != ed25519.SignatureSize {
		return fmt.Errorf("%w: invalid signature length %d", ErrInvalidSignature, len(sigBytes))
	}
	if !ed25519.Verify(pub, CanonicalBytes(sl.Listing), sigBytes) {
		return fmt.Errorf("%w: Ed25519 verification failed", ErrInvalidSignature)
	}
	return nil
}

func writeUint32(buf *bytes.Buffer, v uint32) {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	buf.Write(b[:])
}

func writeUint64(buf *bytes.Buffer, v uint64) {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], v)
	buf.Write(b[:])
}

func writeLenString(buf *bytes.Buffer, s string) {
	writeUint32(buf, uint32(len(s)))
	buf.WriteString(s)
}
