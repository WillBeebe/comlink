package main

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeStageFixture(t *testing.T, asset string, assetBody []byte, metaJSON string) (string, string) {
	t.Helper()
	dir := t.TempDir()
	files := map[string][]byte{
		"comlink-linux-amd64":     []byte("linux-amd64"),
		"comlink-linux-arm64":     []byte("linux-arm64"),
		"comlink-darwin-amd64":    []byte("darwin-amd64"),
		"comlink-darwin-arm64":    []byte("darwin-arm64"),
		"release.json":            []byte(metaJSON),
		"THIRD_PARTY_NOTICES.txt": []byte("notices"),
	}
	files[asset] = assetBody
	var sums strings.Builder
	for name, body := range files {
		sum := sha256.Sum256(body)
		sums.WriteString(hex.EncodeToString(sum[:]) + "  " + name + "\n")
		if name == asset || name == "release.json" || name == "THIRD_PARTY_NOTICES.txt" {
			if err := os.WriteFile(filepath.Join(dir, name), body, 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	sumsBytes := []byte(sums.String())
	if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS"), sumsBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	pinSum := sha256.Sum256(sumsBytes)
	return dir, hex.EncodeToString(pinSum[:])
}

func TestVerifyStageAndReuseUpgrade(t *testing.T) {
	meta := `{"event_version":1,"client_only_commands":true}`
	stage, pin := writeStageFixture(t, "comlink-linux-amd64", []byte("new-binary"), meta)
	if err := verifyStage(stage, pin, "comlink-linux-amd64"); err != nil {
		t.Fatalf("expected valid stage, got %v", err)
	}
	if err := verifyStage(stage, strings.Repeat("0", 64), "comlink-linux-amd64"); err == nil {
		t.Fatalf("expected pin mismatch failure")
	}

	badStage, badPin := writeStageFixture(t, "comlink-linux-amd64", []byte("new-binary"), `{"event_version":2,"client_only_commands":true}`)
	if err := verifyStage(badStage, badPin, "comlink-linux-amd64"); err == nil || !strings.Contains(err.Error(), "incompatible") {
		t.Fatalf("expected incompatible release error, got %v", err)
	}

	binDir := t.TempDir()
	target := filepath.Join(binDir, "comlink")
	if err := os.WriteFile(target, []byte("old-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	artSame := filepath.Join(binDir, "art-same")
	if err := os.WriteFile(artSame, []byte("old-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	outcome, err := reuseOrUpgradeExisting(target, artSame, true, false, os.Geteuid())
	if err != nil || outcome != "reused" {
		t.Fatalf("expected reused, got %q err=%v", outcome, err)
	}

	artNew := filepath.Join(binDir, "art-new")
	if err := os.WriteFile(artNew, []byte("new-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := reuseOrUpgradeExisting(target, artNew, true, false, os.Geteuid()); err == nil {
		t.Fatalf("expected refusal when differing binary without --upgrade")
	}
	outcome, err = reuseOrUpgradeExisting(target, artNew, true, true, os.Geteuid())
	if err != nil || outcome != "upgraded" {
		t.Fatalf("expected upgraded, got %q err=%v", outcome, err)
	}
	got, err := os.ReadFile(target)
	if err != nil || string(got) != "new-binary" {
		t.Fatalf("unexpected upgraded content: %q err=%v", string(got), err)
	}
}

func TestParseLatestRelease(t *testing.T) {
	pin := strings.Repeat("a", 64)
	raw := []byte(`[{"tag_name":"v1.3.0-draft","draft":true,"body":"Manifest-SHA256: ` + pin + `"},{"tag_name":"v1.2.1","draft":false,"body":"Notes\nManifest-SHA256: ` + pin + `\n"}]`)
	lock, err := parseLatestRelease(raw)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if lock.Tag != "v1.2.1" || lock.ManifestSHA256 != pin {
		t.Fatalf("unexpected lock: %+v", lock)
	}
}
