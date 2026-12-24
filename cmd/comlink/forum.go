package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/WillBeebe/comlink/forum"
)

const (
	exitOK    = 0
	exitError = 1
	exitUsage = 2
)

type stringSliceFlag []string

func (s *stringSliceFlag) String() string {
	return strings.Join(*s, ",")
}

func (s *stringSliceFlag) Set(val string) error {
	*s = append(*s, val)
	return nil
}

type optionalUint64Flag struct {
	set bool
	val uint64
}

func (f *optionalUint64Flag) String() string {
	if !f.set {
		return ""
	}
	return strconv.FormatUint(f.val, 10)
}

func (f *optionalUint64Flag) Set(s string) error {
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return fmt.Errorf("invalid unsigned integer %q: %w", s, err)
	}
	f.set = true
	f.val = v
	return nil
}

type uint32Flag uint32

func (f *uint32Flag) String() string {
	return strconv.FormatUint(uint64(*f), 10)
}

func (f *uint32Flag) Set(s string) error {
	v, err := strconv.ParseUint(s, 10, 32)
	if err != nil {
		return fmt.Errorf("invalid uint32 %q: %w", s, err)
	}
	*f = uint32Flag(v)
	return nil
}

type keyFileDocument struct {
	Schema     string `json:"schema"`
	IssuerID   string `json:"issuer_id"`
	PublicKey  string `json:"public_key"`
	PrivateKey string `json:"private_key"`
}

const keyFileSchemaV1 = "forum.issuer-key/v1"

func runForum(args []string) error {
	if code := runForumCommand(args, os.Stdout, os.Stderr); code != exitOK {
		return fmt.Errorf("comlink forum exited with status %d", code)
	}
	return nil
}

func runForumCommand(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printForumUsage(stderr)
		return exitUsage
	}

	switch args[0] {
	case "demo":
		return runDemo(args[1:], stdout, stderr)
	case "search":
		return runSearch(args[1:], stdout, stderr)
	case "verify":
		return runVerify(args[1:], stdout, stderr)
	case "sample":
		return runSample(args[1:], stdout, stderr)
	case "keygen":
		return runKeygen(args[1:], stdout, stderr)
	case "sign":
		return runSign(args[1:], stdout, stderr)
	case "help", "-h", "--help":
		printForumUsage(stdout)
		return exitOK
	default:
		fmt.Fprintf(stderr, "forum: unknown subcommand %q\n\n", args[0])
		printForumUsage(stderr)
		return exitUsage
	}
}

func printForumUsage(w io.Writer) {
	fmt.Fprintln(w, `comlink forum - local, offline-verifiable agent service directory

Usage:
  comlink forum demo                       Run offline self-contained demo (agent-report/v1 JSON)
  comlink forum search --trust <file> --listings <file> [flags]
                                           Verify signed listings and rank matching peers
  comlink forum verify --trust <file> --listings <file> [flags]
                                           Strictly verify signed listings against pinned trust config
  comlink forum sample --out <dir> [flags] Generate a sample trust.json and signed listings.json
  comlink forum keygen --issuer-id <id> --out-private <file>
                                           Generate an Ed25519 issuer keypair
  comlink forum sign --in <listing.json> --key-file <key.json> [--out <signed.json>]
                                           Sign an unsigned service listing JSON

Trust boundary:
  forum verifies signed service metadata and ranks advisory candidates only.
  forum NEVER authorizes work, grants task leases, or approves execution.`)
}

func runDemo(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("demo", flag.ContinueOnError)
	fs.SetOutput(stderr)
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "forum demo: unexpected arguments: %s\n", strings.Join(fs.Args(), " "))
		return exitUsage
	}

	// Deterministic offline evaluation timestamp and ephemeral demo keys.
	refTime := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	sample, err := forum.BuildSampleDataset(refTime, true)
	if err != nil {
		return failReport(stdout, stderr, fmt.Sprintf("Failed to build demo dataset: %v", err), nil)
	}

	trustStore, err := forum.NewTrustStore(sample.Trust)
	if err != nil {
		return failReport(stdout, stderr, fmt.Sprintf("Failed to load demo trust store: %v", err), nil)
	}
	dir, err := forum.NewDirectory(trustStore)
	if err != nil {
		return failReport(stdout, stderr, fmt.Sprintf("Failed to initialize directory: %v", err), nil)
	}

	// Build adversarial negative test cases to prove enforcement offline.
	alphaSeed := sha256.Sum256([]byte("forum-sample-issuer-ops-alpha"))
	privAlpha := ed25519.NewKeyFromSeed(alphaSeed[:])
	unknownSeed := sha256.Sum256([]byte("forum-demo-untrusted-issuer"))
	privUnknown := ed25519.NewKeyFromSeed(unknownSeed[:])

	// 1. Tampered listing: copy valid peer-alpha rev 2 and mutate cost_units without re-signing.
	tampered := sample.Directory.Listings[1]
	tampered.Listing = tampered.Listing.Clone()
	tampered.Listing.Revision = 3
	tampered.Listing.CostUnits = 1

	// 2. Rollback listing: replay valid peer-alpha rev 1 after rev 2 was accepted.
	rollback := sample.Directory.Listings[0]

	// 3. Unknown issuer listing: validly signed by an untrusted key not in TrustConfig.
	unknownListing, err := forum.SignListing(forum.ServiceListing{
		Schema:         forum.ListingSchemaV1,
		PeerID:         "peer-rogue",
		IssuerID:       "issuer-untrusted",
		Revision:       1,
		IssuedAt:       refTime.Add(-5 * time.Minute),
		ExpiresAt:      refTime.Add(1 * time.Hour),
		DisplayName:    "Rogue Peer",
		Capabilities:   []string{"code.review"},
		CostUnits:      1,
		CostUnit:       "credits",
		Availability:   forum.AvailabilityAvailable,
		AvailableSlots: 9,
	}, privUnknown)
	if err != nil {
		return failReport(stdout, stderr, fmt.Sprintf("Failed to sign demo unknown-issuer fixture: %v", err), nil)
	}

	// 4. Expired listing: validly signed by pinned issuer-ops-alpha, but already expired at refTime.
	expiredListing, err := forum.SignListing(forum.ServiceListing{
		Schema:         forum.ListingSchemaV1,
		PeerID:         "peer-expired",
		IssuerID:       "issuer-ops-alpha",
		Revision:       1,
		IssuedAt:       refTime.Add(-4 * time.Hour),
		ExpiresAt:      refTime.Add(-1 * time.Minute),
		DisplayName:    "Expired Peer",
		Capabilities:   []string{"code.review"},
		CostUnits:      5,
		CostUnit:       "credits",
		Availability:   forum.AvailabilityAvailable,
		AvailableSlots: 2,
	}, privAlpha)
	if err != nil {
		return failReport(stdout, stderr, fmt.Sprintf("Failed to sign demo expired fixture: %v", err), nil)
	}

	batch := make([]forum.SignedListing, 0, len(sample.Directory.Listings)+4)
	batch = append(batch, sample.Directory.Listings...)
	batch = append(batch, tampered, rollback, unknownListing, expiredListing)

	ingest := dir.IngestBatch(batch, refTime)

	maxBudget := uint64(50)
	searchResult, err := dir.Search(forum.Query{
		Capabilities:    []string{"code.review"},
		MaxBudget:       &maxBudget,
		CostUnit:        "credits",
		MinAvailability: forum.AvailabilityBusy,
	}, refTime)
	if err != nil {
		return failReport(stdout, stderr, fmt.Sprintf("Demo search failed: %v", err), nil)
	}

	// Verify expected security guarantees inside demo before reporting ok.
	expectedCodes := map[string]bool{
		"invalid_signature": false,
		"rollback":          false,
		"unknown_issuer":    false,
		"expired":           false,
	}
	for _, rej := range ingest.Rejections {
		if _, ok := expectedCodes[rej.Code]; ok {
			expectedCodes[rej.Code] = true
		}
	}
	for code, seen := range expectedCodes {
		if !seen {
			return failReport(stdout, stderr, fmt.Sprintf("Demo security check missing expected rejection %q", code), ingest)
		}
	}
	if !searchResult.AdvisoryOnly || searchResult.AuthorizationGranted {
		return failReport(stdout, stderr, "Demo invariant violation: discovery must remain advisory-only", searchResult)
	}

	result := map[string]any{
		"evaluated_at":             refTime.Format(time.RFC3339),
		"trusted_issuers":          trustStore.IssuerIDs(),
		"ingest":                   ingest,
		"search":                   searchResult,
		"advisory_only":            searchResult.AdvisoryOnly,
		"authorization_granted":    searchResult.AuthorizationGranted,
		"security_checks_enforced": []string{"tampering", "rollback", "unknown_issuer", "expiry", "deterministic_ties"},
	}

	topPeer := ""
	if len(searchResult.Candidates) > 0 {
		topPeer = searchResult.Candidates[0].PeerID
	}
	summary := fmt.Sprintf(
		"Verified %d signed listings across %d active peers, rejected %d invalid listings (tampering, rollback, unknown issuer, expiry), and ranked %d advisory candidates (top: %s).",
		ingest.AcceptedCount,
		ingest.ActivePeers,
		ingest.RejectedCount,
		len(searchResult.Candidates),
		topPeer,
	)

	if err := writeJSONLine(stdout, forum.NewReport(forum.StatusOK, summary, result)); err != nil {
		fmt.Fprintf(stderr, "forum demo: write output: %v\n", err)
		return exitError
	}
	return exitOK
}

func runSearch(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("search", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		trustPath      string
		listingsPath   string
		watermarksPath string
		capabilities   stringSliceFlag
		maxBudget      optionalUint64Flag
		costUnit       string
		minAvailStr    string
		minSlots       uint32Flag
		limit          int
		skipExpired    bool
		nowStr         string
	)

	fs.StringVar(&trustPath, "trust", "", "Path to operator-pinned trust config JSON (required)")
	fs.StringVar(&listingsPath, "listings", "", "Path to caller-supplied signed listings JSON (required)")
	fs.StringVar(&watermarksPath, "watermarks", "", "Optional path to per-peer monotonic revision watermarks JSON")
	fs.Var(&capabilities, "capability", "Required exact capability (repeatable)")
	fs.Var(&maxBudget, "max-budget", "Maximum advertised cost_units")
	fs.StringVar(&costUnit, "cost-unit", "", "Required exact cost_unit (e.g. credits)")
	fs.StringVar(&minAvailStr, "min-availability", string(forum.AvailabilityBusy), "Minimum availability (available, degraded, busy, offline)")
	fs.Var(&minSlots, "min-slots", "Minimum advertised available_slots (uint32)")
	fs.IntVar(&limit, "limit", 0, "Maximum number of ranked candidates to return (0 = all)")
	fs.BoolVar(&skipExpired, "skip-expired", false, "Skip expired listings instead of failing verification (tampering, rollback, and unknown issuers still fail closed)")
	fs.StringVar(&nowStr, "now", "", "Evaluation timestamp in RFC3339 format (defaults to current UTC time)")

	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "forum search: unexpected positional arguments: %s\n", strings.Join(fs.Args(), " "))
		return exitUsage
	}
	if trustPath == "" || listingsPath == "" {
		fmt.Fprintln(stderr, "forum search: --trust and --listings are required")
		return exitUsage
	}

	evalTime, err := parseEvalTime(nowStr)
	if err != nil {
		fmt.Fprintf(stderr, "forum search: %v\n", err)
		return exitUsage
	}
	minAvail, err := forum.ParseAvailability(minAvailStr)
	if err != nil {
		fmt.Fprintf(stderr, "forum search: --min-availability: %v\n", err)
		return exitUsage
	}

	dir, doc, err := loadDirectory(trustPath, listingsPath, watermarksPath)
	if err != nil {
		return failReport(stdout, stderr, fmt.Sprintf("Failed to load directory inputs: %v", err), nil)
	}

	ingest := dir.IngestBatch(doc.Listings, evalTime)

	var fatalRejections []forum.Rejection
	expiredSkippedAtIngest := 0
	for _, rej := range ingest.Rejections {
		if skipExpired && errors.Is(rej.Err, forum.ErrExpired) {
			expiredSkippedAtIngest++
			continue
		}
		fatalRejections = append(fatalRejections, rej)
	}

	if len(fatalRejections) > 0 {
		msg := fmt.Sprintf("Verification failed: rejected %d of %d signed listings.", len(fatalRejections), ingest.TotalInput)
		return failReport(stdout, stderr, msg, map[string]any{
			"evaluated_at": evalTime.Format(time.RFC3339),
			"ingest":       ingest,
		})
	}

	var budgetPtr *uint64
	if maxBudget.set {
		v := maxBudget.val
		budgetPtr = &v
	}

	searchResult, err := dir.Search(forum.Query{
		Capabilities:    []string(capabilities),
		MaxBudget:       budgetPtr,
		CostUnit:        costUnit,
		MinAvailability: minAvail,
		MinSlots:        uint32(minSlots),
		Limit:           limit,
	}, evalTime)
	if err != nil {
		return failReport(stdout, stderr, fmt.Sprintf("Search query failed: %v", err), nil)
	}

	status := forum.StatusOK
	if expiredSkippedAtIngest > 0 || len(searchResult.Candidates) == 0 {
		status = forum.StatusAttention
	}
	summary := fmt.Sprintf(
		"Verified %d listings (%d active peers) and ranked %d advisory candidate(s); authorization_granted=false.",
		ingest.AcceptedCount,
		ingest.ActivePeers,
		len(searchResult.Candidates),
	)
	if expiredSkippedAtIngest > 0 {
		summary = fmt.Sprintf(
			"Verified %d listings (%d expired skipped) and ranked %d advisory candidate(s); authorization_granted=false.",
			ingest.AcceptedCount,
			expiredSkippedAtIngest,
			len(searchResult.Candidates),
		)
	}

	result := map[string]any{
		"evaluated_at":          evalTime.Format(time.RFC3339),
		"ingest":                ingest,
		"search":                searchResult,
		"advisory_only":         searchResult.AdvisoryOnly,
		"authorization_granted": searchResult.AuthorizationGranted,
	}
	if err := writeJSONLine(stdout, forum.NewReport(status, summary, result)); err != nil {
		fmt.Fprintf(stderr, "forum search: write output: %v\n", err)
		return exitError
	}
	return exitOK
}

func runVerify(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		trustPath      string
		listingsPath   string
		watermarksPath string
		nowStr         string
	)
	fs.StringVar(&trustPath, "trust", "", "Path to operator-pinned trust config JSON (required)")
	fs.StringVar(&listingsPath, "listings", "", "Path to caller-supplied signed listings JSON (required)")
	fs.StringVar(&watermarksPath, "watermarks", "", "Optional path to per-peer monotonic revision watermarks JSON")
	fs.StringVar(&nowStr, "now", "", "Evaluation timestamp in RFC3339 format (defaults to current UTC time)")

	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "forum verify: unexpected positional arguments: %s\n", strings.Join(fs.Args(), " "))
		return exitUsage
	}
	if trustPath == "" || listingsPath == "" {
		fmt.Fprintln(stderr, "forum verify: --trust and --listings are required")
		return exitUsage
	}

	evalTime, err := parseEvalTime(nowStr)
	if err != nil {
		fmt.Fprintf(stderr, "forum verify: %v\n", err)
		return exitUsage
	}

	dir, doc, err := loadDirectory(trustPath, listingsPath, watermarksPath)
	if err != nil {
		return failReport(stdout, stderr, fmt.Sprintf("Failed to load verification inputs: %v", err), nil)
	}

	ingest := dir.IngestBatch(doc.Listings, evalTime)
	if ingest.RejectedCount > 0 {
		msg := fmt.Sprintf("Verification failed: %d of %d signed listings rejected.", ingest.RejectedCount, ingest.TotalInput)
		return failReport(stdout, stderr, msg, map[string]any{
			"evaluated_at": evalTime.Format(time.RFC3339),
			"ingest":       ingest,
		})
	}

	summary := fmt.Sprintf("All %d signed listings verified cleanly across %d active peer(s).", ingest.AcceptedCount, ingest.ActivePeers)
	result := map[string]any{
		"evaluated_at": evalTime.Format(time.RFC3339),
		"ingest":       ingest,
	}
	if err := writeJSONLine(stdout, forum.NewReport(forum.StatusOK, summary, result)); err != nil {
		fmt.Fprintf(stderr, "forum verify: write output: %v\n", err)
		return exitError
	}
	return exitOK
}

func runSample(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("sample", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		outDir        string
		nowStr        string
		deterministic bool
	)
	fs.StringVar(&outDir, "out", "", "Output directory for trust.json and listings.json (required)")
	fs.StringVar(&nowStr, "now", "", "Reference timestamp in RFC3339 format (defaults to current UTC time)")
	fs.BoolVar(&deterministic, "deterministic", false, "Use fixed test-only seed keys for reproducible sample output")

	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "forum sample: unexpected positional arguments: %s\n", strings.Join(fs.Args(), " "))
		return exitUsage
	}
	if outDir == "" {
		fmt.Fprintln(stderr, "forum sample: --out is required")
		return exitUsage
	}

	evalTime, err := parseEvalTime(nowStr)
	if err != nil {
		fmt.Fprintf(stderr, "forum sample: %v\n", err)
		return exitUsage
	}

	dataset, err := forum.BuildSampleDataset(evalTime, deterministic)
	if err != nil {
		return failReport(stdout, stderr, fmt.Sprintf("Failed to generate sample dataset: %v", err), nil)
	}

	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return failReport(stdout, stderr, fmt.Sprintf("Failed to create output directory %q: %v", outDir, err), nil)
	}

	trustFile := filepath.Join(outDir, "trust.json")
	listingsFile := filepath.Join(outDir, "listings.json")

	if err := writePrettyJSONFile(trustFile, dataset.Trust, 0o644); err != nil {
		return failReport(stdout, stderr, fmt.Sprintf("Failed to write trust config: %v", err), nil)
	}
	if err := writePrettyJSONFile(listingsFile, dataset.Directory, 0o644); err != nil {
		return failReport(stdout, stderr, fmt.Sprintf("Failed to write listings file: %v", err), nil)
	}

	summary := fmt.Sprintf("Generated sample trust config (%d issuers) and signed directory (%d listings) in %s.",
		len(dataset.Trust.Issuers), len(dataset.Directory.Listings), outDir)
	result := map[string]any{
		"reference_time":       dataset.ReferenceTime.Format(time.RFC3339),
		"trust_file":           trustFile,
		"listings_file":        listingsFile,
		"issuer_count":         len(dataset.Trust.Issuers),
		"listing_count":        len(dataset.Directory.Listings),
		"private_keys_written": false,
	}
	if err := writeJSONLine(stdout, forum.NewReport(forum.StatusOK, summary, result)); err != nil {
		fmt.Fprintf(stderr, "forum sample: write output: %v\n", err)
		return exitError
	}
	return exitOK
}

func runKeygen(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		issuerID   string
		outPrivate string
		desc       string
	)
	fs.StringVar(&issuerID, "issuer-id", "", "Unique issuer identifier (required)")
	fs.StringVar(&outPrivate, "out-private", "", "Output path for new Ed25519 private key JSON (created exclusively with 0600 permissions; refuses existing files or symlinks) (required)")
	fs.StringVar(&desc, "description", "", "Optional human-readable description for the issuer")

	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "forum keygen: unexpected positional arguments: %s\n", strings.Join(fs.Args(), " "))
		return exitUsage
	}
	if issuerID == "" || outPrivate == "" {
		fmt.Fprintln(stderr, "forum keygen: --issuer-id and --out-private are required")
		return exitUsage
	}

	pub, priv, err := forum.GenerateKeypair()
	if err != nil {
		return failReport(stdout, stderr, fmt.Sprintf("Key generation failed: %v", err), nil)
	}

	pubB64 := forum.EncodePublicKey(pub)
	privB64 := forum.EncodePrivateKey(priv)

	keyDoc := keyFileDocument{
		Schema:     keyFileSchemaV1,
		IssuerID:   issuerID,
		PublicKey:  pubB64,
		PrivateKey: privB64,
	}
	if err := os.MkdirAll(filepath.Dir(outPrivate), 0o755); err != nil {
		return failReport(stdout, stderr, fmt.Sprintf("Failed to prepare directory for %q: %v", outPrivate, err), nil)
	}
	if err := writePrettyPrivateJSONFile(outPrivate, keyDoc); err != nil {
		return failReport(stdout, stderr, fmt.Sprintf("Failed to write private key file: %v", err), nil)
	}

	issuerEntry := forum.TrustedIssuer{
		IssuerID:    issuerID,
		PublicKey:   pubB64,
		Description: desc,
	}
	summary := fmt.Sprintf("Generated Ed25519 issuer keypair for %q (fingerprint %s); private key written to %s.",
		issuerID, forum.PublicKeyFingerprint(pub), outPrivate)
	result := map[string]any{
		"issuer":           issuerEntry,
		"fingerprint":      forum.PublicKeyFingerprint(pub),
		"private_key_file": outPrivate,
	}
	if err := writeJSONLine(stdout, forum.NewReport(forum.StatusOK, summary, result)); err != nil {
		fmt.Fprintf(stderr, "forum keygen: write output: %v\n", err)
		return exitError
	}
	return exitOK
}

func runSign(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("sign", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		inPath  string
		keyPath string
		outPath string
	)
	fs.StringVar(&inPath, "in", "", "Path to unsigned ServiceListing JSON (required)")
	fs.StringVar(&keyPath, "key-file", "", "Path to issuer private key JSON created by 'forum keygen' (required)")
	fs.StringVar(&outPath, "out", "", "Optional output path for SignedListing JSON (defaults to stdout)")

	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "forum sign: unexpected positional arguments: %s\n", strings.Join(fs.Args(), " "))
		return exitUsage
	}
	if inPath == "" || keyPath == "" {
		fmt.Fprintln(stderr, "forum sign: --in and --key-file are required")
		return exitUsage
	}

	listingData, err := os.ReadFile(inPath)
	if err != nil {
		return failReport(stdout, stderr, fmt.Sprintf("Read listing %q: %v", inPath, err), nil)
	}
	var listing forum.ServiceListing
	if err := decodeStrictFileJSON(listingData, &listing); err != nil {
		return failReport(stdout, stderr, fmt.Sprintf("Invalid listing JSON in %q: %v", inPath, err), nil)
	}

	keyData, err := os.ReadFile(keyPath)
	if err != nil {
		return failReport(stdout, stderr, fmt.Sprintf("Read key file %q: %v", keyPath, err), nil)
	}
	var keyDoc keyFileDocument
	if err := decodeStrictFileJSON(keyData, &keyDoc); err != nil {
		return failReport(stdout, stderr, fmt.Sprintf("Invalid key file %q: %v", keyPath, err), nil)
	}
	if keyDoc.Schema != keyFileSchemaV1 {
		return failReport(stdout, stderr, fmt.Sprintf("Unsupported key file schema %q (want %q)", keyDoc.Schema, keyFileSchemaV1), nil)
	}
	if keyDoc.IssuerID != "" && keyDoc.IssuerID != listing.IssuerID {
		return failReport(stdout, stderr, fmt.Sprintf("Issuer mismatch: key file is for %q but listing specifies %q", keyDoc.IssuerID, listing.IssuerID), nil)
	}
	priv, err := forum.DecodePrivateKey(keyDoc.PrivateKey)
	if err != nil {
		return failReport(stdout, stderr, fmt.Sprintf("Invalid private key in %q: %v", keyPath, err), nil)
	}

	signed, err := forum.SignListing(listing, priv)
	if err != nil {
		return failReport(stdout, stderr, fmt.Sprintf("Failed to sign listing: %v", err), nil)
	}

	if outPath != "" {
		if err := writePrettyJSONFile(outPath, signed, 0o644); err != nil {
			return failReport(stdout, stderr, fmt.Sprintf("Failed to write signed listing: %v", err), nil)
		}
		summary := fmt.Sprintf("Signed listing for peer %q rev %d and wrote %s.", signed.Listing.PeerID, signed.Listing.Revision, outPath)
		result := map[string]any{
			"output_file": outPath,
			"peer_id":     signed.Listing.PeerID,
			"issuer_id":   signed.Listing.IssuerID,
			"revision":    signed.Listing.Revision,
			"digest":      forum.ListingDigest(signed.Listing),
		}
		if err := writeJSONLine(stdout, forum.NewReport(forum.StatusOK, summary, result)); err != nil {
			fmt.Fprintf(stderr, "forum sign: write output: %v\n", err)
			return exitError
		}
		return exitOK
	}

	if err := writeJSONLine(stdout, signed); err != nil {
		fmt.Fprintf(stderr, "forum sign: write output: %v\n", err)
		return exitError
	}
	return exitOK
}

func loadDirectory(trustPath, listingsPath, watermarksPath string) (*forum.Directory, forum.DirectoryDocument, error) {
	trustStore, err := forum.LoadTrustConfig(trustPath)
	if err != nil {
		return nil, forum.DirectoryDocument{}, err
	}
	doc, err := forum.LoadDirectoryDocument(listingsPath)
	if err != nil {
		return nil, forum.DirectoryDocument{}, err
	}
	var opts []forum.Option
	if watermarksPath != "" {
		wm, err := forum.LoadWatermarksDocument(watermarksPath)
		if err != nil {
			return nil, forum.DirectoryDocument{}, err
		}
		opts = append(opts, forum.WithWatermarks(wm.Revisions))
	}
	dir, err := forum.NewDirectory(trustStore, opts...)
	if err != nil {
		return nil, forum.DirectoryDocument{}, err
	}
	return dir, doc, nil
}

func parseEvalTime(s string) (time.Time, error) {
	if s == "" {
		return time.Now().UTC(), nil
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid --now timestamp %q (want RFC3339): %w", s, err)
	}
	return t.UTC(), nil
}

func decodeStrictFileJSON(data []byte, dst any) error {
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
		return err
	}
	return nil
}

func writeJSONLine(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}

func writePrettyJSONFile(path string, v any, perm os.FileMode) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return os.WriteFile(path, data, perm)
}

func writePrettyPrivateJSONFile(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return writePrivateFileExclusive(path, data)
}

// writePrivateFileExclusive creates path exclusively with 0600 permissions,
// refusing to overwrite an existing file or follow a symlink.
func writePrivateFileExclusive(path string, data []byte) error {
	if _, err := os.Lstat(path); err == nil {
		return fmt.Errorf("refusing to overwrite existing path %q", path)
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat %q: %w", path, err)
	}

	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create private file %q: %w", path, err)
	}

	cleanup := func() {
		_ = f.Close()
		_ = os.Remove(path)
	}

	if err := f.Chmod(0o600); err != nil {
		cleanup()
		return fmt.Errorf("chmod 0600 %q: %w", path, err)
	}
	if _, err := f.Write(data); err != nil {
		cleanup()
		return fmt.Errorf("write %q: %w", path, err)
	}
	if err := f.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("sync %q: %w", path, err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("close %q: %w", path, err)
	}
	return nil
}

func failReport(stdout, stderr io.Writer, msg string, result any) int {
	if result == nil {
		result = map[string]any{"error": msg}
	}
	_ = writeJSONLine(stdout, forum.NewReport(forum.StatusError, msg, result))
	fmt.Fprintf(stderr, "forum: %s\n", msg)
	return exitError
}
