package forum

import (
	"fmt"
	"os"
	"slices"
	"time"

	"github.com/WillBeebe/comlink/forum/internal/faridirectory"
)

type activeEntry struct {
	signed SignedListing
	digest string
}

// Option configures a Directory at construction time.
type Option func(*Directory) error

// WithMaxClockSkew configures the maximum allowed future skew for IssuedAt timestamps.
// Defaults to 0 for strict deterministic offline verification.
func WithMaxClockSkew(d time.Duration) Option {
	return func(dir *Directory) error {
		val, err := faridirectory.TryValidateMaxClockSkew(int64(d))
		if err != nil {
			return err
		}
		if !val.Ok {
			return fmt.Errorf("%s, got %s", val.Message, d)
		}
		dir.maxClockSkew = d
		return nil
	}
}

func toWatermarkEntries(revs map[string]uint64) []faridirectory.WatermarkEntry {
	entries := make([]faridirectory.WatermarkEntry, 0, len(revs))
	for peerID, rev := range revs {
		entries = append(entries, faridirectory.WatermarkEntry{PeerId: peerID, Revision: rev})
	}
	return entries
}

// WithWatermarks pre-seeds per-peer monotonic revision floors (e.g. from prior runs).
func WithWatermarks(revs map[string]uint64) Option {
	return func(dir *Directory) error {
		entries := toWatermarkEntries(revs)
		for start := 0; start < len(entries); start += 512 {
			end := min(start+512, len(entries))
			val, err := faridirectory.TryValidateWatermarkEntries(entries[start:end])
			if err != nil {
				return err
			}
			if !val.Ok {
				return fmt.Errorf("%s", val.Message)
			}
		}
		for peerID, rev := range revs {
			if existing, ok := dir.highWater[peerID]; !ok || rev > existing {
				dir.highWater[peerID] = rev
			}
		}
		return nil
	}
}

// Directory verifies signed service listings, enforces per-peer monotonic
// revisions and expiry, and deterministically ranks matching peers via faridirectory.
type Directory struct {
	trust        *TrustStore
	maxClockSkew time.Duration
	active       map[string]activeEntry
	highWater    map[string]uint64
	lastDigest   map[string]string
}

// NewDirectory constructs a new verified service directory backed by trust.
func NewDirectory(trust *TrustStore, opts ...Option) (*Directory, error) {
	if trust == nil {
		return nil, fmt.Errorf("%w: trust store is required", ErrInvalidTrustConfig)
	}
	d := &Directory{
		trust:      trust,
		active:     make(map[string]activeEntry),
		highWater:  make(map[string]uint64),
		lastDigest: make(map[string]string),
	}
	for _, opt := range opts {
		if opt == nil {
			continue
		}
		if err := opt(d); err != nil {
			return nil, err
		}
	}
	return d, nil
}

// Upsert verifies a single signed listing against the operator trust store,
// delegates monotonic/clock-skew/expiry state transitions to faridirectory,
// and updates the active directory entry.
func (d *Directory) Upsert(sl SignedListing, now time.Time) error {
	if err := d.trust.VerifySignedListing(sl); err != nil {
		return err
	}

	peerID := sl.Listing.PeerID
	digest := ListingDigest(sl.Listing)
	hw, exists := d.highWater[peerID]
	prevDigest, hasDigest := d.lastDigest[peerID]
	issuedUTC := sl.Listing.IssuedAt.UTC()
	expiresUTC := sl.Listing.ExpiresAt.UTC()
	nowUTC := now.UTC()

	dec, err := faridirectory.TryEvaluateUpsertDecision(faridirectory.UpsertInput{
		HasHighWater:  exists,
		HighWater:     hw,
		HasPrevDigest: hasDigest,
		PrevDigest:    prevDigest,
		NewDigest:     digest,
		PeerId:        peerID,
		Revision:      sl.Listing.Revision,
		IssuedSec:     issuedUTC.Unix(),
		IssuedNsec:    int64(issuedUTC.Nanosecond()),
		ExpiresSec:    expiresUTC.Unix(),
		ExpiresNsec:   int64(expiresUTC.Nanosecond()),
		NowSec:        nowUTC.Unix(),
		NowNsec:       int64(nowUTC.Nanosecond()),
		MaxSkewNs:     int64(d.maxClockSkew),
	})
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidListing, err)
	}

	if dec.DeleteActive {
		delete(d.active, peerID)
	}
	if dec.AdvanceHw {
		d.highWater[peerID] = sl.Listing.Revision
		d.lastDigest[peerID] = digest
	}
	if !dec.Accepted {
		switch dec.Code {
		case "rollback":
			return fmt.Errorf("%w: %s", ErrRollback, dec.Message)
		case "equivocation":
			return fmt.Errorf("%w: %s", ErrEquivocation, dec.Message)
		case "replay_revision":
			return fmt.Errorf("%w: %s", ErrReplayRevision, dec.Message)
		case "not_yet_valid":
			return fmt.Errorf("%w: %s", ErrNotYetValid, dec.Message)
		case "expired":
			return fmt.Errorf("%w: %s", ErrExpired, dec.Message)
		default:
			return fmt.Errorf("%w: %s", ErrInvalidListing, dec.Message)
		}
	}

	cloned := SignedListing{
		Listing:   sl.Listing.Clone(),
		Signature: sl.Signature,
	}
	cloned.Listing.IssuedAt = issuedUTC
	cloned.Listing.ExpiresAt = expiresUTC

	d.active[peerID] = activeEntry{signed: cloned, digest: digest}
	return nil
}

// IngestBatch verifies and admits each listing in order, recording both
// accepted peers and structured rejections without aborting the batch.
func (d *Directory) IngestBatch(listings []SignedListing, now time.Time) IngestReport {
	report := IngestReport{
		TotalInput: len(listings),
		Rejections: []Rejection{},
	}
	acceptedSet := make(map[string]struct{})
	for i, sl := range listings {
		if err := d.Upsert(sl, now); err != nil {
			report.RejectedCount++
			if _, stillActive := d.active[sl.Listing.PeerID]; !stillActive {
				delete(acceptedSet, sl.Listing.PeerID)
			}
			report.Rejections = append(report.Rejections, Rejection{
				Index:    i,
				PeerID:   sl.Listing.PeerID,
				IssuerID: sl.Listing.IssuerID,
				Revision: sl.Listing.Revision,
				Code:     RejectionCode(err),
				Reason:   err.Error(),
				Err:      err,
			})
			continue
		}
		report.AcceptedCount++
		acceptedSet[sl.Listing.PeerID] = struct{}{}
	}

	acceptedPeers := make([]string, 0, len(acceptedSet))
	for peerID := range acceptedSet {
		acceptedPeers = append(acceptedPeers, peerID)
	}
	slices.Sort(acceptedPeers)

	report.AcceptedPeers = acceptedPeers
	report.ActivePeers = len(d.active)
	report.HighWaterMarks = d.HighWaterMarks()
	return report
}

// HighWaterMarks returns a copy of the highest accepted revision per peer.
func (d *Directory) HighWaterMarks() map[string]uint64 {
	cp := make(map[string]uint64, len(d.highWater))
	for k, v := range d.highWater {
		cp[k] = v
	}
	return cp
}

// ActiveListings returns a deterministic, peer-ID-sorted snapshot of unexpired active listings at now.
func (d *Directory) ActiveListings(now time.Time) []SignedListing {
	nowUTC := now.UTC()
	entries := make([]activeEntry, 0, len(d.active))
	filterIn := make([]faridirectory.ActiveFilterEntry, 0, len(d.active))
	for _, entry := range d.active {
		l := entry.signed.Listing
		idx := uint64(len(entries))
		entries = append(entries, entry)
		filterIn = append(filterIn, faridirectory.ActiveFilterEntry{
			Idx:         idx,
			PeerId:      l.PeerID,
			IssuedSec:   l.IssuedAt.UTC().Unix(),
			IssuedNsec:  int64(l.IssuedAt.UTC().Nanosecond()),
			ExpiresSec:  l.ExpiresAt.UTC().Unix(),
			ExpiresNsec: int64(l.ExpiresAt.UTC().Nanosecond()),
		})
	}
	orderedIdx, err := faridirectory.TryFilterAndSortActiveIndices(filterIn, nowUTC.Unix(), int64(nowUTC.Nanosecond()), int64(d.maxClockSkew))
	if err != nil {
		return nil
	}
	out := make([]SignedListing, 0, len(orderedIdx))
	for _, idx := range orderedIdx {
		entry := entries[idx]
		out = append(out, SignedListing{
			Listing:   entry.signed.Listing.Clone(),
			Signature: entry.signed.Signature,
		})
	}
	return out
}

// Search evaluates q against active unexpired verified listings and ranks matching peers via faridirectory.
func (d *Directory) Search(q Query, now time.Time) (SearchResult, error) {
	nowUTC := now.UTC()
	var hasBudget bool
	var maxBudget uint64
	if q.MaxBudget != nil {
		hasBudget = true
		maxBudget = *q.MaxBudget
	}

	entries := make([]activeEntry, 0, len(d.active))
	searchIn := make([]faridirectory.SearchListingInput, 0, len(d.active))
	for _, entry := range d.active {
		l := entry.signed.Listing
		idx := uint64(len(entries))
		entries = append(entries, entry)
		searchIn = append(searchIn, faridirectory.SearchListingInput{
			Idx:            idx,
			PeerId:         l.PeerID,
			IssuedSec:      l.IssuedAt.UTC().Unix(),
			IssuedNsec:     int64(l.IssuedAt.UTC().Nanosecond()),
			ExpiresSec:     l.ExpiresAt.UTC().Unix(),
			ExpiresNsec:    int64(l.ExpiresAt.UTC().Nanosecond()),
			Capabilities:   l.Capabilities,
			CostUnits:      l.CostUnits,
			CostUnit:       l.CostUnit,
			Availability:   string(l.Availability),
			AvailableSlots: uint64(l.AvailableSlots),
		})
	}

	out, err := faridirectory.TryFilterAndRankDirectory(
		faridirectory.QueryInput{
			Capabilities:    q.Capabilities,
			HasMaxBudget:    hasBudget,
			MaxBudget:       maxBudget,
			CostUnit:        q.CostUnit,
			MinAvailability: string(q.MinAvailability),
			MinSlots:        uint64(q.MinSlots),
			Limit:           int64(q.Limit),
		},
		searchIn,
		nowUTC.Unix(),
		int64(nowUTC.Nanosecond()),
		int64(d.maxClockSkew),
	)
	if err != nil {
		return SearchResult{}, fmt.Errorf("%w: %v", ErrInvalidQuery, err)
	}
	if !out.Ok {
		return SearchResult{}, fmt.Errorf("%w: %s", ErrInvalidQuery, out.Message)
	}

	matches := make([]RankedCandidate, 0, len(out.Candidates))
	for _, cand := range out.Candidates {
		entry := entries[cand.Idx]
		cloned := entry.signed.Listing.Clone()
		var headroom *uint64
		if cand.HasBudgetHeadroom {
			h := cand.BudgetHeadroom
			headroom = &h
		}
		matches = append(matches, RankedCandidate{
			Rank:                int(cand.Rank),
			PeerID:              cloned.PeerID,
			IssuerID:            cloned.IssuerID,
			Revision:            cloned.Revision,
			Digest:              entry.digest,
			DisplayName:         cloned.DisplayName,
			Endpoint:            cloned.Endpoint,
			Capabilities:        cloned.Capabilities,
			MatchedCapabilities: slices.Clone(q.Capabilities),
			ExactCapabilitySet:  cand.ExactCapabilitySet,
			CostUnits:           cloned.CostUnits,
			CostUnit:            cloned.CostUnit,
			BudgetHeadroom:      headroom,
			Availability:        cloned.Availability,
			AvailableSlots:      cloned.AvailableSlots,
			ExpiresAt:           cloned.ExpiresAt.UTC(),
			Metadata:            cloned.Metadata,
			AdvisoryOnly:        cand.AdvisoryOnly,
		})
	}

	normalizedQuery := q
	normalizedQuery.MinAvailability = Availability(out.NormalizedMinAvailability)
	if q.Capabilities != nil {
		normalizedQuery.Capabilities = slices.Clone(q.Capabilities)
	}

	return SearchResult{
		EvaluatedAt:          nowUTC,
		Query:                normalizedQuery,
		TotalActiveListings:  int(out.TotalActiveListings),
		ExpiredSkipped:       int(out.ExpiredSkipped),
		TotalMatched:         int(out.TotalMatched),
		Candidates:           matches,
		AdvisoryOnly:         out.AdvisoryOnly,
		AuthorizationGranted: out.AuthorizationGranted,
		Notice:               out.Notice,
	}, nil
}

// ParseDirectoryDocument strictly decodes and validates a DirectoryDocument JSON payload.
func ParseDirectoryDocument(data []byte) (DirectoryDocument, error) {
	var doc DirectoryDocument
	if err := decodeStrictJSON(data, &doc); err != nil {
		return DirectoryDocument{}, fmt.Errorf("%w: %v", ErrInvalidListing, err)
	}
	if val, err := faridirectory.TryValidateDirectorySchema(doc.Schema); err != nil {
		return DirectoryDocument{}, fmt.Errorf("%w: %v", ErrInvalidSchema, err)
	} else if !val.Ok {
		return DirectoryDocument{}, fmt.Errorf("%w: %s", ErrInvalidSchema, val.Message)
	}
	return doc, nil
}

// LoadDirectoryDocument reads and strictly decodes a caller-supplied signed listings file.
func LoadDirectoryDocument(path string) (DirectoryDocument, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return DirectoryDocument{}, fmt.Errorf("read directory document %q: %w", path, err)
	}
	return ParseDirectoryDocument(data)
}

// ParseWatermarksDocument strictly decodes and validates a WatermarksDocument JSON payload.
func ParseWatermarksDocument(data []byte) (WatermarksDocument, error) {
	var doc WatermarksDocument
	if err := decodeStrictJSON(data, &doc); err != nil {
		return WatermarksDocument{}, fmt.Errorf("parse watermarks: %w", err)
	}
	entries := toWatermarkEntries(doc.Revisions)
	if len(entries) <= 512 {
		val, err := faridirectory.TryValidateWatermarksDoc(doc.Schema, entries)
		if err != nil {
			return WatermarksDocument{}, err
		}
		if !val.Ok {
			if val.Code == "invalid_schema" {
				return WatermarksDocument{}, fmt.Errorf("%w: %s", ErrInvalidSchema, val.Message)
			}
			return WatermarksDocument{}, fmt.Errorf("%s", val.Message)
		}
	} else {
		if val, err := faridirectory.TryValidateWatermarksDoc(doc.Schema, entries[:512]); err != nil {
			return WatermarksDocument{}, err
		} else if !val.Ok {
			return WatermarksDocument{}, fmt.Errorf("%s", val.Message)
		}
		for start := 512; start < len(entries); start += 512 {
			end := min(start+512, len(entries))
			if val, err := faridirectory.TryValidateWatermarkEntries(entries[start:end]); err != nil {
				return WatermarksDocument{}, err
			} else if !val.Ok {
				return WatermarksDocument{}, fmt.Errorf("%s", val.Message)
			}
		}
	}
	return doc, nil
}

// LoadWatermarksDocument reads and validates a per-peer revision watermark file.
func LoadWatermarksDocument(path string) (WatermarksDocument, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return WatermarksDocument{}, fmt.Errorf("read watermarks %q: %w", path, err)
	}
	return ParseWatermarksDocument(data)
}
