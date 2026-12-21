// Command install installs a verified release, a pinned local candidate, or a
// native build of an explicitly trusted source checkout.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/WillBeebe/comlink/internal/clientversion"
	"github.com/WillBeebe/comlink/scripts/internal/clientrelease"
	"github.com/WillBeebe/comlink/scripts/policy"
)

const repoSlug = "WillBeebe/comlink"

var (
	supportedAssets = map[string]bool{
		"comlink-linux-amd64":  true,
		"comlink-linux-arm64":  true,
		"comlink-darwin-amd64": true,
		"comlink-darwin-arm64": true,
	}
	shaLineRe     = regexp.MustCompile(`^([0-9a-f]{64})  ([a-zA-Z0-9._-]+)$`)
	manifestPinRe = regexp.MustCompile(`(?m)^Manifest-SHA256: ([0-9a-f]{64})$`)
	tagRe         = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+(?:-[a-zA-Z0-9.]+)?$`)
	pinRe         = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

type ghRelease struct {
	TagName string `json:"tag_name"`
	Draft   bool   `json:"draft"`
	Body    string `json:"body"`
}

func currentPlatform(goos, goarch string) (policy.Platform, string) {
	switch goos + "/" + goarch {
	case "linux/amd64":
		return policy.PlatformLinuxAmd64, "comlink-linux-amd64"
	case "linux/arm64":
		return policy.PlatformLinuxArm64, "comlink-linux-arm64"
	case "darwin/amd64":
		return policy.PlatformDarwinAmd64, "comlink-darwin-amd64"
	case "darwin/arm64":
		return policy.PlatformDarwinArm64, "comlink-darwin-arm64"
	default:
		return policy.PlatformUnsupportedPlatform, ""
	}
}

func findRepoRoot(explicit string) (string, error) {
	if explicit != "" {
		return filepath.Abs(explicit)
	}
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "release-lock.json")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", errors.New("could not locate release-lock.json")
		}
		dir = parent
	}
}

func verifyStage(directory, asset string, lock clientrelease.Lock) error {
	sumsPath := filepath.Join(directory, "SHA256SUMS")
	st, err := os.Lstat(sumsPath)
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() || st.Size() > 16384 {
		return evalManifestError(false, false, false, false, false, false)
	}
	sumsDigest, err := clientrelease.SHA256File(sumsPath)
	if err != nil {
		return err
	}
	if sumsDigest != lock.ManifestSHA256 {
		return evalManifestError(true, false, false, false, false, false)
	}

	rawSums, err := os.ReadFile(sumsPath)
	if err != nil {
		return err
	}
	entries := map[string]string{}
	for _, line := range strings.Split(strings.TrimRight(string(rawSums), "\n"), "\n") {
		if line == "" {
			continue
		}
		m := shaLineRe.FindStringSubmatch(line)
		if len(m) != 3 {
			return errors.New("invalid release manifest")
		}
		if _, dup := entries[m[2]]; dup {
			return errors.New("invalid release manifest")
		}
		entries[m[2]] = m[1]
	}

	expectedFiles := map[string]bool{
		"release.json":            true,
		"THIRD_PARTY_NOTICES.txt": true,
	}
	for a := range supportedAssets {
		expectedFiles[a] = true
	}
	filesExact := len(entries) == len(expectedFiles)
	if filesExact {
		for k := range entries {
			if !expectedFiles[k] {
				filesExact = false
				break
			}
		}
	}
	if !filesExact {
		return evalManifestError(true, true, false, false, false, false)
	}

	artifactsVerified := true
	for _, name := range []string{asset, "release.json", "THIRD_PARTY_NOTICES.txt"} {
		p := filepath.Join(directory, name)
		lst, err := os.Lstat(p)
		if err != nil || !lst.Mode().IsRegular() || lst.Size() > 100_000_000 {
			artifactsVerified = false
			break
		}
		got, err := clientrelease.SHA256File(p)
		if err != nil || got != entries[name] {
			artifactsVerified = false
			break
		}
	}
	if !artifactsVerified {
		return evalManifestError(true, true, true, false, false, false)
	}

	var meta clientrelease.Metadata
	metaRaw, err := os.ReadFile(filepath.Join(directory, "release.json"))
	if err != nil {
		return err
	}
	if err := json.Unmarshal(metaRaw, &meta); err != nil {
		return err
	}
	if err := evalManifestError(true, true, true, true, meta.EventVersion == 1, meta.ClientOnlyCommands); err != nil {
		return err
	}
	if lock.Tag != "v"+meta.Version || meta.Protocol != clientversion.Current(meta.Version).Protocol {
		return fmt.Errorf("incompatible release %s. Check its version and native protocol support", lock.Tag)
	}
	if len(meta.Artifacts) != len(supportedAssets) {
		return errors.New("incomplete release artifact table")
	}
	for name := range supportedAssets {
		if meta.Artifacts[name] != entries[name] {
			return fmt.Errorf("release metadata disagrees with SHA256SUMS for %s", name)
		}
	}
	return nil
}

func evalManifestError(sizeOK, pinMatches, filesExact, artifactsVerified, eventVersionOne, clientOnly bool) error {
	v, err := policy.EvaluateReleaseManifest(sizeOK, pinMatches, filesExact, artifactsVerified, eventVersionOne, clientOnly)
	if err != nil {
		return err
	}
	if v.Tag() == policy.ManifestVerdictTagManifestRefuse {
		reason, _ := v.ManifestRefuseReason()
		return errors.New(reason.String())
	}
	return nil
}

func parseLatestRelease(raw []byte) (clientrelease.Lock, error) {
	var releases []ghRelease
	if err := json.Unmarshal(raw, &releases); err != nil {
		return clientrelease.Lock{}, err
	}
	for _, r := range releases {
		if r.Draft {
			continue
		}
		matches := manifestPinRe.FindAllStringSubmatch(strings.ReplaceAll(r.Body, "\r\n", "\n"), -1)
		if len(matches) != 1 {
			return clientrelease.Lock{}, errors.New("release lacks one authenticated manifest pin")
		}
		return clientrelease.Lock{Tag: r.TagName, ManifestSHA256: matches[0][1]}, nil
	}
	return clientrelease.Lock{}, errors.New("no release available")
}

type installOptions struct {
	root, home, candidate, manifestSHA string
	fromSource, latest, reuse, upgrade bool
}

func (o installOptions) validate() error {
	if (o.latest && (o.fromSource || o.candidate != "")) || (o.fromSource && o.candidate != "") {
		return errors.New("select only one of --from-source, --candidate or --latest")
	}
	if o.candidate != "" && !pinRe.MatchString(o.manifestSHA) {
		return errors.New("--candidate requires a trusted --manifest-sha256 digest")
	}
	if o.candidate == "" && o.manifestSHA != "" {
		return errors.New("--manifest-sha256 requires --candidate")
	}
	return nil
}

// The candidate directory is a transport, never the source of the trust pin.
func readLock(path string) (clientrelease.Lock, error) {
	var lock clientrelease.Lock
	raw, err := readRegular(path, 16384)
	if err != nil {
		return lock, err
	}
	if err := json.Unmarshal(raw, &lock); err != nil {
		return lock, err
	}
	return lock, nil
}

func readRegular(path string, max int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > max {
		return nil, fmt.Errorf("unexpected file or size for %s", filepath.Base(path))
	}
	return os.ReadFile(path)
}

func (o installOptions) resolveRelease() (clientrelease.Lock, error) {
	if o.candidate != "" {
		lock, err := readLock(filepath.Join(o.candidate, "candidate-release-lock.json"))
		if err != nil {
			return lock, err
		}
		if lock.ManifestSHA256 != o.manifestSHA {
			return lock, errors.New("candidate lock differs from the trusted manifest digest")
		}
		return lock, nil
	}
	if !o.latest {
		return readLock(filepath.Join(o.root, "release-lock.json"))
	}
	out, err := exec.Command("gh", "api", fmt.Sprintf("repos/%s/releases?per_page=20", repoSlug)).Output()
	if err != nil {
		return clientrelease.Lock{}, err
	}
	return parseLatestRelease(out)
}

func (o installOptions) stage(stage, asset string, lock clientrelease.Lock) error {
	if o.fromSource {
		m, notices, err := clientrelease.Prepare(o.root, clientversion.Source)
		if err != nil {
			return err
		}
		if err := m.Build(o.root, stage, runtime.GOOS, runtime.GOARCH); err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(stage, "THIRD_PARTY_NOTICES.txt"), notices, 0o644)
	}
	files := []string{"SHA256SUMS", asset, "release.json", "THIRD_PARTY_NOTICES.txt"}
	if o.candidate != "" {
		// Copy, then verify the private copy. Never modify or run a file in a
		// caller-supplied candidate directory.
		for _, name := range files {
			raw, err := readRegular(filepath.Join(o.candidate, name), 100_000_000)
			if err != nil {
				return err
			}
			if err := os.WriteFile(filepath.Join(stage, name), raw, 0o644); err != nil {
				return err
			}
		}
	} else {
		args := []string{"release", "download", lock.Tag, "--repo", repoSlug, "--dir", stage}
		for _, name := range files {
			args = append(args, "--pattern", name)
		}
		dl := exec.Command("gh", args...)
		dl.Stdout, dl.Stderr = os.Stdout, os.Stderr
		if err := dl.Run(); err != nil {
			return err
		}
	}
	return verifyStage(stage, asset, lock)
}

// Only probe a binary built locally or verified against an independent pin.
// A valid checksum alone says nothing about the client's protocol support.
func verifyBinary(path, version string) error {
	if err := os.Chmod(path, 0o755); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "version")
	cmd.Dir = filepath.Dir(path)
	cmd.Env = []string{"HOME=" + cmd.Dir}
	raw, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("handset version check failed: %w", err)
	}
	var info clientversion.Info
	if err := json.Unmarshal(raw, &info); err != nil || info != clientversion.Current(version) {
		return errors.New("handset version or native protocol differs from the expected release")
	}
	return nil
}

var legacyTag = regexp.MustCompile(`^v1\.[0-4]\.`)

func runInstall(o installOptions) error {
	if err := o.validate(); err != nil {
		return err
	}
	euid := os.Geteuid()
	plat, asset := currentPlatform(runtime.GOOS, runtime.GOARCH)
	platformOK, err := policy.PlatformSupported(plat)
	if err != nil {
		return err
	}
	if o.home == "" {
		o.home, err = os.UserHomeDir()
		if err != nil {
			return err
		}
	}
	if !filepath.IsAbs(o.home) {
		return errors.New("install home must be absolute")
	}
	localDir := filepath.Join(o.home, ".local")
	binDir := filepath.Join(localDir, "bin")
	parentSafe := clientrelease.IsSafeParentDir(o.home) && clientrelease.IsSafeParentDir(localDir) && clientrelease.IsSafeParentDir(binDir)
	if euid == 0 || !platformOK || !parentSafe {
		return errors.New("install as an ordinary user on a supported platform with safe, owned parent directories")
	}
	var lock clientrelease.Lock
	version, label := clientversion.Source, "local source v"+clientversion.Source
	if !o.fromSource {
		lock, err = o.resolveRelease()
		if err != nil {
			return err
		}
		pinValid := tagRe.MatchString(lock.Tag) && pinRe.MatchString(lock.ManifestSHA256)
		if o.candidate != "" {
			if !pinValid {
				return errors.New("invalid candidate pin")
			}
		} else {
			if legacyTag.MatchString(lock.Tag) {
				return fmt.Errorf("%s predates native V3 support. Use --from-source from a reviewed checkout or --candidate with a trusted --manifest-sha256", lock.Tag)
			}
			_, ghErr := exec.LookPath("gh")
			precheck, err := policy.EvaluateInstallPrecheck(false, platformOK, ghErr == nil, pinValid, parentSafe)
			if err != nil {
				return err
			}
			if precheck.Tag() == policy.InstallVerdictTagInstallRefuse {
				reason, _ := precheck.InstallRefuseReason()
				return errors.New(reason.String())
			}
		}
		version, label = strings.TrimPrefix(lock.Tag, "v"), lock.Tag
	}

	target := filepath.Join(binDir, "comlink")
	if err := clientrelease.CheckTarget(target, o.reuse, o.upgrade); err != nil {
		return err
	}
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		return err
	}
	stage, err := os.MkdirTemp(binDir, ".comlink-install-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	if err := o.stage(stage, asset, lock); err != nil {
		return err
	}
	stagedAsset := filepath.Join(stage, asset)
	if err := verifyBinary(stagedAsset, version); err != nil {
		return err
	}
	if err := os.Rename(filepath.Join(stage, "THIRD_PARTY_NOTICES.txt"), filepath.Join(stage, clientrelease.NoticesName)); err != nil {
		return err
	}
	outcome, err := clientrelease.Activate(target, stagedAsset, o.reuse, o.upgrade)
	if err != nil {
		return err
	}
	fmt.Printf("%s %s at %s\n", outcome, label, target)
	return nil
}

func main() {
	var opts installOptions
	flag.BoolVar(&opts.upgrade, "upgrade", false, "atomically install the reviewed client, retaining the previous executable")
	flag.BoolVar(&opts.reuse, "reuse", false, "reuse an already installed byte-identical client")
	flag.BoolVar(&opts.latest, "latest", false, "explicitly select the newest non-draft release")
	flag.BoolVar(&opts.fromSource, "from-source", false, "build this reviewed checkout for the host using published module pins")
	flag.StringVar(&opts.candidate, "candidate", "", "local client release directory produced by scripts/tools/build")
	flag.StringVar(&opts.manifestSHA, "manifest-sha256", "", "independently reviewed SHA-256 of the candidate SHA256SUMS")
	flag.StringVar(&opts.home, "install-home", "", "absolute home directory for staging (defaults to your home)")
	flag.StringVar(&opts.root, "root", "", "Comlink repository checkout (defaults to auto-detected)")
	flag.Parse()
	if flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	if opts.candidate == "" && !opts.latest {
		root, err := findRepoRoot(opts.root)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Comlink installation refused: %v\n", err)
			os.Exit(1)
		}
		opts.root = root
	}
	if err := runInstall(opts); err != nil {
		fmt.Fprintf(os.Stderr, "Comlink installation refused: %v\n", err)
		os.Exit(1)
	}
}
