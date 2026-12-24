package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/WillBeebe/comlink/forum"
)

type decodedReport struct {
	Schema  string         `json:"schema"`
	Project string         `json:"project"`
	Status  string         `json:"status"`
	Summary string         `json:"summary"`
	Result  map[string]any `json:"result"`
}

func decodeSingleReport(t *testing.T, data []byte) decodedReport {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(data))
	var rep decodedReport
	if err := dec.Decode(&rep); err != nil {
		t.Fatalf("stdout is not valid JSON: %v\nraw: %s", err, string(data))
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		t.Fatalf("stdout must contain exactly one JSON object, found trailing token: %v", extra)
	}
	if rep.Schema != forum.ReportSchemaV1 {
		t.Fatalf("schema=%q, want %q", rep.Schema, forum.ReportSchemaV1)
	}
	if rep.Project != "forum" {
		t.Fatalf("project=%q, want %q", rep.Project, "forum")
	}
	switch rep.Status {
	case forum.StatusOK, forum.StatusAttention, forum.StatusError:
	default:
		t.Fatalf("invalid status %q", rep.Status)
	}
	if strings.TrimSpace(rep.Summary) == "" {
		t.Fatal("summary must be non-empty")
	}
	if rep.Result == nil {
		t.Fatal("result must be a non-nil JSON object")
	}
	return rep
}

func TestCLIDemoContract(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := runForumCommand([]string{"demo"}, &stdout, &stderr)
	if code != exitOK {
		t.Fatalf("demo exited %d, stderr=%s", code, stderr.String())
	}
	if stderr.Len() != 0 {
		t.Fatalf("expected empty stderr on demo success, got %q", stderr.String())
	}

	rep := decodeSingleReport(t, stdout.Bytes())
	if rep.Status != forum.StatusOK {
		t.Fatalf("demo status=%q, want ok", rep.Status)
	}
	if adv, ok := rep.Result["advisory_only"].(bool); !ok || !adv {
		t.Fatalf("expected advisory_only=true, got %#v", rep.Result["advisory_only"])
	}
	if auth, ok := rep.Result["authorization_granted"].(bool); !ok || auth {
		t.Fatalf("expected authorization_granted=false, got %#v", rep.Result["authorization_granted"])
	}

	// Extra arguments to demo must fail with usage exit code.
	stdout.Reset()
	stderr.Reset()
	if code := runForumCommand([]string{"demo", "extra"}, &stdout, &stderr); code != exitUsage {
		t.Fatalf("demo extra args exit=%d, want %d", code, exitUsage)
	}
}

func TestCLISampleVerifySearchRoundTrip(t *testing.T) {
	tmpDir := t.TempDir()
	nowStr := "2026-12-13T12:00:00Z"

	var stdout, stderr bytes.Buffer
	if code := runForumCommand([]string{"sample", "--out", tmpDir, "--now", nowStr, "--deterministic"}, &stdout, &stderr); code != exitOK {
		t.Fatalf("sample exit=%d stderr=%s", code, stderr.String())
	}
	sampleRep := decodeSingleReport(t, stdout.Bytes())
	if sampleRep.Status != forum.StatusOK {
		t.Fatalf("sample status=%q, want ok", sampleRep.Status)
	}

	trustPath := filepath.Join(tmpDir, "trust.json")
	listingsPath := filepath.Join(tmpDir, "listings.json")

	trustBytes, err := os.ReadFile(trustPath)
	if err != nil {
		t.Fatalf("read trust.json: %v", err)
	}
	if strings.Contains(string(trustBytes), "private_key") {
		t.Fatal("sample trust.json must never contain private keys")
	}

	// Verify passes cleanly.
	stdout.Reset()
	stderr.Reset()
	if code := runForumCommand([]string{"verify", "--trust", trustPath, "--listings", listingsPath, "--now", nowStr}, &stdout, &stderr); code != exitOK {
		t.Fatalf("verify exit=%d stderr=%s", code, stderr.String())
	}
	verifyRep := decodeSingleReport(t, stdout.Bytes())
	if verifyRep.Status != forum.StatusOK {
		t.Fatalf("verify status=%q, want ok", verifyRep.Status)
	}

	// Search ranks matching peers deterministically.
	stdout.Reset()
	stderr.Reset()
	code := runForumCommand([]string{
		"search",
		"--trust", trustPath,
		"--listings", listingsPath,
		"--capability", "code.review",
		"--max-budget", "50",
		"--cost-unit", "credits",
		"--now", nowStr,
	}, &stdout, &stderr)
	if code != exitOK {
		t.Fatalf("search exit=%d stderr=%s", code, stderr.String())
	}
	searchRep := decodeSingleReport(t, stdout.Bytes())
	if searchRep.Status != forum.StatusOK {
		t.Fatalf("search status=%q, want ok", searchRep.Status)
	}
	searchObj := searchRep.Result["search"].(map[string]any)
	candidates := searchObj["candidates"].([]any)
	if len(candidates) != 5 {
		t.Fatalf("expected 5 ranked candidates, got %d", len(candidates))
	}
	first := candidates[0].(map[string]any)
	if first["peer_id"] != "peer-delta" {
		t.Fatalf("expected top peer peer-delta, got %v", first["peer_id"])
	}
}

func TestCLISearchAndVerifyNegativePaths(t *testing.T) {
	tmpDir := t.TempDir()
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	nowStr := now.Format(time.RFC3339)

	dataset, err := forum.BuildSampleDataset(now, true)
	if err != nil {
		t.Fatalf("BuildSampleDataset: %v", err)
	}
	trustPath := filepath.Join(tmpDir, "trust.json")
	if err := writePrettyJSONFile(trustPath, dataset.Trust, 0o644); err != nil {
		t.Fatalf("write trust: %v", err)
	}

	// 1. Tampered listing fails both verify and search with exit code 1.
	tamperedDoc := dataset.Directory
	tamperedDoc.Listings = append([]forum.SignedListing(nil), dataset.Directory.Listings...)
	tamperedDoc.Listings[1].Listing = tamperedDoc.Listings[1].Listing.Clone()
	tamperedDoc.Listings[1].Listing.CostUnits = 1
	tamperedPath := filepath.Join(tmpDir, "tampered.json")
	if err := writePrettyJSONFile(tamperedPath, tamperedDoc, 0o644); err != nil {
		t.Fatalf("write tampered: %v", err)
	}

	var stdout, stderr bytes.Buffer
	if code := runForumCommand([]string{"verify", "--trust", trustPath, "--listings", tamperedPath, "--now", nowStr}, &stdout, &stderr); code != exitError {
		t.Fatalf("verify tampered exit=%d, want %d", code, exitError)
	}
	rep := decodeSingleReport(t, stdout.Bytes())
	if rep.Status != forum.StatusError {
		t.Fatalf("verify tampered status=%q, want error", rep.Status)
	}

	stdout.Reset()
	stderr.Reset()
	if code := runForumCommand([]string{"search", "--trust", trustPath, "--listings", tamperedPath, "--capability", "code.review", "--now", nowStr}, &stdout, &stderr); code != exitError {
		t.Fatalf("search tampered exit=%d, want %d", code, exitError)
	}

	// 2. Rollback enforced via --watermarks fails with exit code 1.
	validPath := filepath.Join(tmpDir, "valid.json")
	if err := writePrettyJSONFile(validPath, dataset.Directory, 0o644); err != nil {
		t.Fatalf("write valid: %v", err)
	}
	wmPath := filepath.Join(tmpDir, "watermarks.json")
	if err := writePrettyJSONFile(wmPath, forum.WatermarksDocument{
		Schema:    forum.WatermarksSchemaV1,
		Revisions: map[string]uint64{"peer-alpha": 10},
	}, 0o644); err != nil {
		t.Fatalf("write watermarks: %v", err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := runForumCommand([]string{"search", "--trust", trustPath, "--listings", validPath, "--watermarks", wmPath, "--now", nowStr}, &stdout, &stderr); code != exitError {
		t.Fatalf("search rollback via watermarks exit=%d, want %d", code, exitError)
	}

	// 3. Expired listings: strict search fails (exit 1); --skip-expired succeeds with status attention.
	futureStr := now.Add(48 * time.Hour).Format(time.RFC3339)
	stdout.Reset()
	stderr.Reset()
	if code := runForumCommand([]string{"search", "--trust", trustPath, "--listings", validPath, "--now", futureStr}, &stdout, &stderr); code != exitError {
		t.Fatalf("strict search expired exit=%d, want %d", code, exitError)
	}
	stdout.Reset()
	stderr.Reset()
	if code := runForumCommand([]string{"search", "--trust", trustPath, "--listings", validPath, "--skip-expired", "--now", futureStr}, &stdout, &stderr); code != exitOK {
		t.Fatalf("skip-expired search exit=%d, want %d (stderr=%s)", code, exitOK, stderr.String())
	}
	expRep := decodeSingleReport(t, stdout.Bytes())
	if expRep.Status != forum.StatusAttention {
		t.Fatalf("skip-expired status=%q, want attention", expRep.Status)
	}

	// 4. Usage errors return exitUsage (2).
	for _, badArgs := range [][]string{
		{},
		{"unknown-cmd"},
		{"search"},
		{"verify", "--trust", trustPath},
		{"search", "--trust", trustPath, "--listings", validPath, "--now", "not-a-time"},
	} {
		stdout.Reset()
		stderr.Reset()
		if code := runForumCommand(badArgs, &stdout, &stderr); code != exitUsage {
			t.Fatalf("args %v exit=%d, want %d", badArgs, code, exitUsage)
		}
	}
}

func TestCLIKeygenAndSignRoundTrip(t *testing.T) {
	tmpDir := t.TempDir()
	keyPath := filepath.Join(tmpDir, "issuer.key.json")

	var stdout, stderr bytes.Buffer
	if code := runForumCommand([]string{"keygen", "--issuer-id", "issuer-local", "--out-private", keyPath}, &stdout, &stderr); code != exitOK {
		t.Fatalf("keygen exit=%d stderr=%s", code, stderr.String())
	}
	keyRep := decodeSingleReport(t, stdout.Bytes())
	issuerMap := keyRep.Result["issuer"].(map[string]any)
	pubKey := issuerMap["public_key"].(string)

	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	unsignedPath := filepath.Join(tmpDir, "unsigned.json")
	unsigned := forum.ServiceListing{
		Schema:         forum.ListingSchemaV1,
		PeerID:         "peer-custom",
		IssuerID:       "issuer-local",
		Revision:       1,
		IssuedAt:       now.Add(-time.Minute),
		ExpiresAt:      now.Add(time.Hour),
		Capabilities:   []string{"docs.lint"},
		CostUnits:      10,
		CostUnit:       "credits",
		Availability:   forum.AvailabilityAvailable,
		AvailableSlots: 2,
	}
	if err := writePrettyJSONFile(unsignedPath, unsigned, 0o644); err != nil {
		t.Fatalf("write unsigned: %v", err)
	}

	signedPath := filepath.Join(tmpDir, "signed.json")
	stdout.Reset()
	stderr.Reset()
	if code := runForumCommand([]string{"sign", "--in", unsignedPath, "--key-file", keyPath, "--out", signedPath}, &stdout, &stderr); code != exitOK {
		t.Fatalf("sign exit=%d stderr=%s", code, stderr.String())
	}

	signedBytes, err := os.ReadFile(signedPath)
	if err != nil {
		t.Fatalf("read signed: %v", err)
	}
	var sl forum.SignedListing
	if err := json.Unmarshal(signedBytes, &sl); err != nil {
		t.Fatalf("unmarshal signed: %v", err)
	}

	trustPath := filepath.Join(tmpDir, "trust.json")
	if err := writePrettyJSONFile(trustPath, forum.TrustConfig{
		Schema: forum.TrustSchemaV1,
		Issuers: []forum.TrustedIssuer{
			{IssuerID: "issuer-local", PublicKey: pubKey},
		},
	}, 0o644); err != nil {
		t.Fatalf("write trust: %v", err)
	}
	dirPath := filepath.Join(tmpDir, "dir.json")
	if err := writePrettyJSONFile(dirPath, forum.DirectoryDocument{
		Schema:   forum.DirectorySchemaV1,
		Listings: []forum.SignedListing{sl},
	}, 0o644); err != nil {
		t.Fatalf("write dir: %v", err)
	}

	stdout.Reset()
	stderr.Reset()
	if code := runForumCommand([]string{"verify", "--trust", trustPath, "--listings", dirPath, "--now", now.Format(time.RFC3339)}, &stdout, &stderr); code != exitOK {
		t.Fatalf("verify signed listing exit=%d stderr=%s", code, stderr.String())
	}
}

func TestCLIKeygenExclusivePrivateFile(t *testing.T) {
	tmpDir := t.TempDir()

	// 1. Fresh target is created with exact mode 0600.
	freshPath := filepath.Join(tmpDir, "fresh.key.json")
	var stdout, stderr bytes.Buffer
	if code := runForumCommand([]string{"keygen", "--issuer-id", "issuer-fresh", "--out-private", freshPath}, &stdout, &stderr); code != exitOK {
		t.Fatalf("keygen fresh exit=%d stderr=%s", code, stderr.String())
	}
	info, err := os.Lstat(freshPath)
	if err != nil {
		t.Fatalf("lstat fresh key: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("fresh private key mode=%04o, want 0600", got)
	}

	// 2. Existing 0644 target is refused (exit 1) and old contents and mode remain untouched.
	existingPath := filepath.Join(tmpDir, "existing.key.json")
	originalContent := []byte("original-non-key-content\n")
	if err := os.WriteFile(existingPath, originalContent, 0o644); err != nil {
		t.Fatalf("seed existing 0644 file: %v", err)
	}
	if err := os.Chmod(existingPath, 0o644); err != nil {
		t.Fatalf("chmod existing 0644 file: %v", err)
	}

	stdout.Reset()
	stderr.Reset()
	if code := runForumCommand([]string{"keygen", "--issuer-id", "issuer-overwrite", "--out-private", existingPath}, &stdout, &stderr); code != exitError {
		t.Fatalf("keygen existing 0644 exit=%d, want %d", code, exitError)
	}
	rep := decodeSingleReport(t, stdout.Bytes())
	if rep.Status != forum.StatusError {
		t.Fatalf("keygen existing status=%q, want error", rep.Status)
	}
	gotContent, err := os.ReadFile(existingPath)
	if err != nil {
		t.Fatalf("read existing file after refused keygen: %v", err)
	}
	if !bytes.Equal(gotContent, originalContent) {
		t.Fatalf("existing file content modified: got %q, want %q", string(gotContent), string(originalContent))
	}
	existingInfo, err := os.Lstat(existingPath)
	if err != nil {
		t.Fatalf("lstat existing file: %v", err)
	}
	if got := existingInfo.Mode().Perm(); got != 0o644 {
		t.Fatalf("existing file mode changed: got %04o, want 0644", got)
	}

	// 3a. Symlink pointing to an existing file is refused and target remains untouched.
	realTarget := filepath.Join(tmpDir, "real-target.txt")
	targetContent := []byte("do-not-clobber\n")
	if err := os.WriteFile(realTarget, targetContent, 0o644); err != nil {
		t.Fatalf("seed symlink target: %v", err)
	}
	linkPath := filepath.Join(tmpDir, "link-existing.key.json")
	if err := os.Symlink(realTarget, linkPath); err != nil {
		t.Fatalf("create symlink: %v", err)
	}

	stdout.Reset()
	stderr.Reset()
	if code := runForumCommand([]string{"keygen", "--issuer-id", "issuer-symlink", "--out-private", linkPath}, &stdout, &stderr); code != exitError {
		t.Fatalf("keygen symlink exit=%d, want %d", code, exitError)
	}
	linkRep := decodeSingleReport(t, stdout.Bytes())
	if linkRep.Status != forum.StatusError {
		t.Fatalf("keygen symlink status=%q, want error", linkRep.Status)
	}
	afterTarget, err := os.ReadFile(realTarget)
	if err != nil {
		t.Fatalf("read symlink target after refused keygen: %v", err)
	}
	if !bytes.Equal(afterTarget, targetContent) {
		t.Fatalf("symlink target modified: got %q, want %q", string(afterTarget), string(targetContent))
	}

	// 3b. Dangling symlink pointing to a non-existent target is also refused and never creates target.
	danglingTarget := filepath.Join(tmpDir, "dangling-dest.key.json")
	danglingLink := filepath.Join(tmpDir, "dangling-link.key.json")
	if err := os.Symlink(danglingTarget, danglingLink); err != nil {
		t.Fatalf("create dangling symlink: %v", err)
	}

	stdout.Reset()
	stderr.Reset()
	if code := runForumCommand([]string{"keygen", "--issuer-id", "issuer-dangling", "--out-private", danglingLink}, &stdout, &stderr); code != exitError {
		t.Fatalf("keygen dangling symlink exit=%d, want %d", code, exitError)
	}
	if _, err := os.Lstat(danglingTarget); !os.IsNotExist(err) {
		t.Fatalf("dangling symlink target should not have been created, lstat err=%v", err)
	}
}

func TestCLISkipExpiredSuppressesSupersededAndRespectsWatermarks(t *testing.T) {
	tmpDir := t.TempDir()
	pub, priv, err := forum.GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}

	trustPath := filepath.Join(tmpDir, "trust.json")
	if err := writePrettyJSONFile(trustPath, forum.TrustConfig{
		Schema: forum.TrustSchemaV1,
		Issuers: []forum.TrustedIssuer{
			{IssuerID: "issuer-ops", PublicKey: forum.EncodePublicKey(pub)},
		},
	}, 0o644); err != nil {
		t.Fatalf("write trust: %v", err)
	}

	t10 := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	t11 := time.Date(2026, 12, 13, 11, 0, 0, 0, time.UTC)
	t12 := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	t13 := time.Date(2026, 12, 13, 13, 0, 0, 0, time.UTC)
	t18 := time.Date(2026, 12, 13, 18, 0, 0, 0, time.UTC)

	rev1, err := forum.SignListing(forum.ServiceListing{
		Schema:         forum.ListingSchemaV1,
		PeerID:         "peer-p",
		IssuerID:       "issuer-ops",
		Revision:       1,
		IssuedAt:       t10,
		ExpiresAt:      t18,
		Capabilities:   []string{"code.review"},
		CostUnits:      20,
		CostUnit:       "credits",
		Availability:   forum.AvailabilityAvailable,
		AvailableSlots: 2,
	}, priv)
	if err != nil {
		t.Fatalf("sign rev1: %v", err)
	}
	rev2, err := forum.SignListing(forum.ServiceListing{
		Schema:         forum.ListingSchemaV1,
		PeerID:         "peer-p",
		IssuerID:       "issuer-ops",
		Revision:       2,
		IssuedAt:       t10.Add(10 * time.Minute),
		ExpiresAt:      t12,
		Capabilities:   []string{"code.review"},
		CostUnits:      20,
		CostUnit:       "credits",
		Availability:   forum.AvailabilityOffline,
		AvailableSlots: 0,
	}, priv)
	if err != nil {
		t.Fatalf("sign rev2: %v", err)
	}

	batchPath := filepath.Join(tmpDir, "batch.json")
	if err := writePrettyJSONFile(batchPath, forum.DirectoryDocument{
		Schema:   forum.DirectorySchemaV1,
		Listings: []forum.SignedListing{rev1, rev2},
	}, 0o644); err != nil {
		t.Fatalf("write batch: %v", err)
	}

	// At 11:00, rev 2 is active and offline -> 0 candidates.
	var stdout, stderr bytes.Buffer
	code := runForumCommand([]string{
		"search", "--trust", trustPath, "--listings", batchPath,
		"--capability", "code.review", "--skip-expired", "--now", t11.Format(time.RFC3339),
	}, &stdout, &stderr)
	if code != exitOK {
		t.Fatalf("search 11:00 exit=%d stderr=%s", code, stderr.String())
	}
	rep11 := decodeSingleReport(t, stdout.Bytes())
	cands11 := rep11.Result["search"].(map[string]any)["candidates"].([]any)
	if len(cands11) != 0 {
		t.Fatalf("search 11:00 expected 0 candidates, got %d", len(cands11))
	}

	// At 13:00, rev 2 is expired and supersedes rev 1 -> still 0 candidates (rev 1 NOT resurrected).
	stdout.Reset()
	stderr.Reset()
	code = runForumCommand([]string{
		"search", "--trust", trustPath, "--listings", batchPath,
		"--capability", "code.review", "--skip-expired", "--now", t13.Format(time.RFC3339),
	}, &stdout, &stderr)
	if code != exitOK {
		t.Fatalf("search 13:00 exit=%d stderr=%s", code, stderr.String())
	}
	rep13 := decodeSingleReport(t, stdout.Bytes())
	if rep13.Status != forum.StatusAttention {
		t.Fatalf("search 13:00 status=%q, want attention", rep13.Status)
	}
	cands13 := rep13.Result["search"].(map[string]any)["candidates"].([]any)
	if len(cands13) != 0 {
		t.Fatalf("search 13:00 must not resurrect superseded rev 1, got %v", cands13)
	}

	// Expired rev 2 alone against watermark 3 must fail closed with exit 1 (rollback), NOT exit 0.
	onlyRev2Path := filepath.Join(tmpDir, "rev2.json")
	if err := writePrettyJSONFile(onlyRev2Path, forum.DirectoryDocument{
		Schema:   forum.DirectorySchemaV1,
		Listings: []forum.SignedListing{rev2},
	}, 0o644); err != nil {
		t.Fatalf("write rev2: %v", err)
	}
	wmPath := filepath.Join(tmpDir, "wm.json")
	if err := writePrettyJSONFile(wmPath, forum.WatermarksDocument{
		Schema:    forum.WatermarksSchemaV1,
		Revisions: map[string]uint64{"peer-p": 3},
	}, 0o644); err != nil {
		t.Fatalf("write watermarks: %v", err)
	}

	stdout.Reset()
	stderr.Reset()
	code = runForumCommand([]string{
		"search", "--trust", trustPath, "--listings", onlyRev2Path,
		"--watermarks", wmPath, "--skip-expired", "--now", t13.Format(time.RFC3339),
	}, &stdout, &stderr)
	if code != exitError {
		t.Fatalf("expired rev 2 under watermark 3 with --skip-expired exit=%d, want %d", code, exitError)
	}
	wmRep := decodeSingleReport(t, stdout.Bytes())
	if wmRep.Status != forum.StatusError {
		t.Fatalf("watermark rollback status=%q, want error", wmRep.Status)
	}
	ingestObj := wmRep.Result["ingest"].(map[string]any)
	rejs := ingestObj["rejections"].([]any)
	if len(rejs) != 1 || rejs[0].(map[string]any)["code"] != "rollback" {
		t.Fatalf("expected rollback rejection code, got %v", rejs)
	}
}

func TestCLISearchMinSlotsUint32Bounds(t *testing.T) {
	tmpDir := t.TempDir()
	nowStr := "2026-12-13T12:00:00Z"

	var stdout, stderr bytes.Buffer
	if code := runForumCommand([]string{"sample", "--out", tmpDir, "--now", nowStr, "--deterministic"}, &stdout, &stderr); code != exitOK {
		t.Fatalf("sample exit=%d stderr=%s", code, stderr.String())
	}
	trustPath := filepath.Join(tmpDir, "trust.json")
	listingsPath := filepath.Join(tmpDir, "listings.json")

	// MaxUint32 (4294967295) is valid and filters out all sample peers (0 matches).
	stdout.Reset()
	stderr.Reset()
	code := runForumCommand([]string{
		"search", "--trust", trustPath, "--listings", listingsPath,
		"--min-slots", "4294967295", "--now", nowStr,
	}, &stdout, &stderr)
	if code != exitOK {
		t.Fatalf("search --min-slots 4294967295 exit=%d stderr=%s", code, stderr.String())
	}
	rep := decodeSingleReport(t, stdout.Bytes())
	cands := rep.Result["search"].(map[string]any)["candidates"].([]any)
	if len(cands) != 0 {
		t.Fatalf("expected 0 candidates for --min-slots 4294967295, got %d", len(cands))
	}

	// MaxUint32 + 1 (4294967296) must be rejected with exitUsage (2), never truncated to 0.
	stdout.Reset()
	stderr.Reset()
	code = runForumCommand([]string{
		"search", "--trust", trustPath, "--listings", listingsPath,
		"--min-slots", "4294967296", "--now", nowStr,
	}, &stdout, &stderr)
	if code != exitUsage {
		t.Fatalf("search --min-slots 4294967296 exit=%d, want %d", code, exitUsage)
	}

	// Negative value must also be rejected with exitUsage (2).
	stdout.Reset()
	stderr.Reset()
	code = runForumCommand([]string{
		"search", "--trust", trustPath, "--listings", listingsPath,
		"--min-slots", "-1", "--now", nowStr,
	}, &stdout, &stderr)
	if code != exitUsage {
		t.Fatalf("search --min-slots -1 exit=%d, want %d", code, exitUsage)
	}
}

func TestComlinkForumDispatch(t *testing.T) {
	if err := run([]string{"forum", "--help"}); err != nil {
		t.Fatalf("comlink forum --help failed: %v", err)
	}
	if err := run([]string{"forum", "help"}); err != nil {
		t.Fatalf("comlink forum help failed: %v", err)
	}
	got, _ := runCaptureJSON(t, []string{"forum", "demo"})
	if got["project"] != "forum" || got["status"] != forum.StatusOK {
		t.Fatalf("unexpected comlink forum demo report: %v", got)
	}
	res, ok := got["result"].(map[string]any)
	if !ok {
		t.Fatalf("missing demo result object: %v", got)
	}
	if adv, _ := res["advisory_only"].(bool); !adv {
		t.Fatalf("expected advisory_only=true, got %v", res["advisory_only"])
	}
	if auth, ok := res["authorization_granted"].(bool); !ok || auth {
		t.Fatalf("expected authorization_granted=false, got %v", res["authorization_granted"])
	}
	if err := run([]string{"forum", "unknown-subcommand"}); err == nil {
		t.Fatal("expected unknown forum subcommand to fail")
	}
	if err := run([]string{"forum"}); err == nil {
		t.Fatal("expected bare comlink forum invocation to fail with usage error")
	}
}
