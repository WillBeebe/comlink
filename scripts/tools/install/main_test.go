package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/WillBeebe/comlink/internal/clientversion"
	"github.com/WillBeebe/comlink/scripts/internal/clientrelease"
)

const testVersion = "1.5.1-beta.1"

func writeStageFixture(t *testing.T, asset string, assetBody []byte, change func(*clientrelease.Metadata)) (string, clientrelease.Lock) {
	t.Helper()
	dir := t.TempDir()
	files := map[string][]byte{
		"comlink-linux-amd64":     []byte("linux-amd64"),
		"comlink-linux-arm64":     []byte("linux-arm64"),
		"comlink-darwin-amd64":    []byte("darwin-amd64"),
		"comlink-darwin-arm64":    []byte("darwin-arm64"),
		"THIRD_PARTY_NOTICES.txt": []byte("notices"),
	}
	files[asset] = assetBody
	meta := clientrelease.Metadata{
		Version: testVersion, EventVersion: 1, ClientOnlyCommands: true,
		Protocol:  clientversion.Current(testVersion).Protocol,
		Artifacts: map[string]string{},
	}
	for name := range supportedAssets {
		meta.Artifacts[name] = fmt.Sprintf("%x", sha256.Sum256(files[name]))
	}
	if change != nil {
		change(&meta)
	}
	files["release.json"] = mustJSON(t, meta)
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
	lock := clientrelease.Lock{Tag: "v" + testVersion, ManifestSHA256: hex.EncodeToString(pinSum[:])}
	if err := os.WriteFile(filepath.Join(dir, "candidate-release-lock.json"), mustJSON(t, lock), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir, lock
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestVerifyStage(t *testing.T) {
	const asset = "comlink-linux-amd64"
	stage, lock := writeStageFixture(t, asset, []byte("new-binary"), nil)
	if err := verifyStage(stage, asset, lock); err != nil {
		t.Fatal(err)
	}
	bad := lock
	bad.ManifestSHA256 = strings.Repeat("0", 64)
	if err := verifyStage(stage, asset, bad); err == nil {
		t.Fatal("wrong manifest pin accepted")
	}
	bad = lock
	bad.Tag = "v1.7.0"
	if err := verifyStage(stage, asset, bad); err == nil {
		t.Fatal("wrong version accepted")
	}
	for name, change := range map[string]func(*clientrelease.Metadata){
		"events":            func(m *clientrelease.Metadata) { m.EventVersion = 2 },
		"server":            func(m *clientrelease.Metadata) { m.ClientOnlyCommands = false },
		"legacy":            func(m *clientrelease.Metadata) { m.Protocol = clientversion.Protocol{} },
		"admission":         func(m *clientrelease.Metadata) { m.AdmissionDomain = "legacy" },
		"introduction":      func(m *clientrelease.Metadata) { m.IntroductionDomain = "legacy" },
		"agreement":         func(m *clientrelease.Metadata) { m.AgreementVersion = 2 },
		"receiver":          func(m *clientrelease.Metadata) { m.ManagedReceiver = 0 },
		"otherPlatformHash": func(m *clientrelease.Metadata) { m.Artifacts["comlink-darwin-arm64"] = strings.Repeat("0", 64) },
		"missingArtifact":   func(m *clientrelease.Metadata) { delete(m.Artifacts, asset) },
	} {
		t.Run(name, func(t *testing.T) {
			stage, lock := writeStageFixture(t, asset, []byte("new-binary"), change)
			if err := verifyStage(stage, asset, lock); err == nil {
				t.Fatal("accepted incompatible release")
			}
		})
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

func TestCandidateRequiresIndependentPin(t *testing.T) {
	dir, lock := writeStageFixture(t, "comlink-linux-amd64", []byte("binary"), nil)
	for _, opts := range []installOptions{
		{candidate: dir}, {manifestSHA: lock.ManifestSHA256},
		{candidate: dir, manifestSHA: lock.ManifestSHA256, latest: true},
		{candidate: dir, manifestSHA: lock.ManifestSHA256, fromSource: true},
		{latest: true, fromSource: true},
	} {
		if err := opts.validate(); err == nil {
			t.Fatalf("accepted ambiguous selection: %+v", opts)
		}
	}
	opts := installOptions{candidate: dir, manifestSHA: strings.Repeat("0", 64)}
	if _, err := opts.resolveRelease(); err == nil {
		t.Fatal("accepted candidate's self-declared pin")
	}
}

func TestLocalCandidateInstallAndRollback(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("installer refuses root")
	}
	_, asset := currentPlatform(runtime.GOOS, runtime.GOARCH)
	if asset == "" {
		t.Skip("unsupported platform")
	}
	home := t.TempDir()
	if err := os.Chmod(home, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", t.TempDir()) // Candidate install must work without gh.
	bin := filepath.Join(home, ".local", "bin")
	target := filepath.Join(bin, "comlink")
	build := func(info clientversion.Info, extra string) installOptions {
		t.Helper()
		body := fmt.Sprintf("#!/bin/sh\ntest \"$1\" = version || exit 1\necho '%s'\n# %s\n", mustJSON(t, info), extra)
		dir, lock := writeStageFixture(t, asset, []byte(body), nil)
		return installOptions{home: home, candidate: dir, manifestSHA: lock.ManifestSHA256}
	}
	current := clientversion.Current(testVersion)
	fresh := build(current, "first")
	if err := runInstall(fresh); err != nil {
		t.Fatal(err)
	}
	fresh.reuse = true
	if err := runInstall(fresh); err != nil {
		t.Fatal(err)
	}
	before, err := clientrelease.SHA256File(target)
	if err != nil {
		t.Fatal(err)
	}
	checkPreserved := func() {
		t.Helper()
		if got, err := clientrelease.SHA256File(target); err != nil || got != before {
			t.Fatalf("changed previous binary: %s, %v", got, err)
		}
	}
	legacy := current
	legacy.AgreementVersion = 2
	bad := build(legacy, "bad version output")
	bad.upgrade = true
	if err := runInstall(bad); err == nil || !strings.Contains(err.Error(), "protocol") {
		t.Fatalf("wrong protocol: %v", err)
	}
	checkPreserved()
	bad = build(current, "changed after build")
	bad.upgrade = true
	if err := os.WriteFile(filepath.Join(bad.candidate, asset), []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runInstall(bad); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Fatalf("wrong checksum: %v", err)
	}
	checkPreserved()
	next := build(current, "second")
	next.reuse = true
	if err := runInstall(next); err == nil {
		t.Fatal("replaced differing binary without --upgrade")
	}
	checkPreserved()
	next.upgrade = true
	if err := runInstall(next); err != nil {
		t.Fatal(err)
	}
	if got, err := clientrelease.SHA256File(target); err != nil || got == before {
		t.Fatalf("upgrade did not replace binary: %s, %v", got, err)
	}
	rollback := filepath.Join(bin, "comlink.previous-"+before[:16])
	if err := os.Rename(rollback, target); err != nil {
		t.Fatal(err)
	}
	checkPreserved()
}

func TestLegacyPinRefusesBeforeInstall(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("installer refuses root")
	}
	home := t.TempDir()
	if err := os.Chmod(home, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, tag := range []string{"v1.2.0", "v1.3.0"} {
		root := t.TempDir()
		lock := clientrelease.Lock{Tag: tag, ManifestSHA256: strings.Repeat("a", 64)}
		if err := os.WriteFile(filepath.Join(root, "release-lock.json"), mustJSON(t, lock), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := runInstall(installOptions{home: home, root: root}); err == nil || !strings.Contains(err.Error(), "--from-source") {
			t.Fatalf("unexpected refusal: %v", err)
		}
	}
	if _, err := os.Lstat(filepath.Join(home, ".local")); !os.IsNotExist(err) {
		t.Fatal("legacy pin wrote to home")
	}
}

func TestPinnedAndLatestDownload(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("installer refuses root")
	}
	_, asset := currentPlatform(runtime.GOOS, runtime.GOARCH)
	if asset == "" {
		t.Skip("unsupported platform")
	}
	home := t.TempDir()
	if err := os.Chmod(home, 0o700); err != nil {
		t.Fatal(err)
	}
	body := fmt.Sprintf("#!/bin/sh\ntest \"$1\" = version || exit 1\necho '%s'\n", mustJSON(t, clientversion.Current(testVersion)))
	dir, lock := writeStageFixture(t, asset, []byte(body), nil)
	if err := os.WriteFile(filepath.Join(dir, "release-lock.json"), mustJSON(t, lock), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	t.Setenv("FIXTURE", dir)
	t.Setenv("TAG", lock.Tag)
	t.Setenv("RELEASES", string(mustJSON(t, []ghRelease{{TagName: lock.Tag, Body: "test\r\nManifest-SHA256: " + lock.ManifestSHA256 + "\r\n"}})))
	// Emulate only gh's read-only API query and per-file release download.
	const gh = `#!/bin/sh
set -eu
if test "$1" = api; then
    printf '%s' "$RELEASES"
    exit 0
fi
test "$1 $2 $3 $4 $5 $6" = "release download $TAG --repo WillBeebe/comlink --dir"
dst="$7"
shift 7
while test "$#" -gt 0; do
    test "$1" = --pattern
    /bin/cp "$FIXTURE/$2" "$dst/$2"
    shift 2
done
`
	if err := os.WriteFile(filepath.Join(dir, "gh"), []byte(gh), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := runInstall(installOptions{home: home, root: dir}); err != nil {
		t.Fatal(err)
	}
	if err := runInstall(installOptions{home: home, latest: true, reuse: true}); err != nil {
		t.Fatal(err)
	}
}

func TestSourceRefusesLocalReplacements(t *testing.T) {
	root := t.TempDir()
	mod := []byte("module github.com/WillBeebe/comlink\nrequire (\n github.com/WillBeebe/nexum/v3 v3.7.0\n)\nreplace github.com/WillBeebe/nexum/v3 => ../nexum\n")
	if err := os.WriteFile(filepath.Join(root, "go.mod"), mod, 0o600); err != nil {
		t.Fatal(err)
	}
	opts := installOptions{root: root, fromSource: true}
	if err := opts.stage(t.TempDir(), "comlink-linux-amd64", clientrelease.Lock{}); err == nil || !strings.Contains(err.Error(), "replace") {
		t.Fatalf("local replacement: %v", err)
	}
}
