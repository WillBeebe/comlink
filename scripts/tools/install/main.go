// Command install installs the pinned Comlink client, or explicitly selects the newest non-draft release.
package main

import (
	"crypto/sha256"
	"encoding/hex"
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
	"syscall"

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

type releaseLock struct {
	Tag            string `json:"tag"`
	ManifestSHA256 string `json:"manifest_sha256"`
}

type ghRelease struct {
	TagName string `json:"tag_name"`
	Draft   bool   `json:"draft"`
	Body    string `json:"body"`
}

type releaseMeta struct {
	EventVersion       int  `json:"event_version"`
	ClientOnlyCommands bool `json:"client_only_commands"`
}

func sha256File(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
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

func verifyStage(directory, pin, asset string) error {
	sumsPath := filepath.Join(directory, "SHA256SUMS")
	st, err := os.Stat(sumsPath)
	if err != nil {
		return err
	}
	sumsDigest, err := sha256File(sumsPath)
	if err != nil {
		return err
	}
	sizeOK := st.Size() <= 16384
	pinMatches := sumsDigest == pin
	if !sizeOK || !pinMatches {
		return evalManifestError(sizeOK, pinMatches, false, false, false, false)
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
		got, err := sha256File(p)
		if err != nil || got != entries[name] {
			artifactsVerified = false
			break
		}
	}
	if !artifactsVerified {
		return evalManifestError(true, true, true, false, false, false)
	}

	var meta releaseMeta
	metaRaw, err := os.ReadFile(filepath.Join(directory, "release.json"))
	if err != nil {
		return err
	}
	if err := json.Unmarshal(metaRaw, &meta); err != nil {
		return err
	}
	return evalManifestError(true, true, true, true, meta.EventVersion == 1, meta.ClientOnlyCommands)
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

func isRegularOwnedSafeExecutable(info os.FileInfo, euid int) bool {
	if !info.Mode().IsRegular() {
		return false
	}
	perm := info.Mode().Perm()
	if perm&0o022 != 0 || perm&0o111 == 0 {
		return false
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return int(st.Uid) == euid
	}
	return true
}

func isSafeParentDir(path string, euid int) bool {
	lst, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return true
	}
	if err != nil {
		return false
	}
	if lst.Mode()&os.ModeSymlink != 0 || !lst.IsDir() {
		return false
	}
	if lst.Mode().Perm()&0o022 != 0 {
		return false
	}
	if st, ok := lst.Sys().(*syscall.Stat_t); ok {
		return int(st.Uid) == euid
	}
	return true
}

func reuseOrUpgradeExisting(target, artifact string, reuse, upgrade bool, euid int) (string, error) {
	lst, err := os.Lstat(target)
	if err != nil {
		return "", err
	}
	isSymlink := lst.Mode()&os.ModeSymlink != 0
	safe := !isSymlink && isRegularOwnedSafeExecutable(lst, euid)
	var sameDigest bool
	var oldDigest string
	if safe {
		oldDigest, err = sha256File(target)
		if err != nil {
			return "", err
		}
		artDigest, err := sha256File(artifact)
		if err != nil {
			return "", err
		}
		sameDigest = oldDigest == artDigest
	}

	action, err := policy.EvaluateExistingTarget(true, isSymlink, safe, sameDigest, reuse, upgrade)
	if err != nil {
		return "", err
	}
	switch action.Tag() {
	case policy.TargetActionTagTargetReuseExisting:
		return "reused", nil
	case policy.TargetActionTagTargetUpgradeExisting:
		backup := filepath.Join(filepath.Dir(target), "comlink.previous-"+oldDigest[:16])
		if blst, err := os.Lstat(backup); err == nil {
			if blst.Mode()&os.ModeSymlink != 0 {
				return "", errors.New("rollback executable conflicts")
			}
			bd, err := sha256File(backup)
			if err != nil || bd != oldDigest {
				return "", errors.New("rollback executable conflicts")
			}
		} else if os.IsNotExist(err) {
			if err := os.Link(target, backup); err != nil {
				return "", err
			}
		} else {
			return "", err
		}
		curDigest, err := sha256File(target)
		if err != nil || curDigest != oldDigest {
			return "", errors.New("installed client changed during upgrade")
		}
		if err := os.Chmod(artifact, 0o755); err != nil {
			return "", err
		}
		if err := os.Rename(artifact, target); err != nil {
			return "", err
		}
		return "upgraded", nil
	default:
		reason, _ := action.TargetRefuseReason()
		return "", errors.New(reason.String())
	}
}

func parseLatestRelease(raw []byte) (releaseLock, error) {
	var releases []ghRelease
	if err := json.Unmarshal(raw, &releases); err != nil {
		return releaseLock{}, err
	}
	for _, r := range releases {
		if r.Draft {
			continue
		}
		matches := manifestPinRe.FindAllStringSubmatch(r.Body, -1)
		if len(matches) != 1 {
			return releaseLock{}, errors.New("release lacks one authenticated manifest pin")
		}
		return releaseLock{Tag: r.TagName, ManifestSHA256: matches[0][1]}, nil
	}
	return releaseLock{}, errors.New("no release available")
}

func runInstall(root string, reuse, upgrade, latest bool) error {
	euid := os.Geteuid()
	plat, asset := currentPlatform(runtime.GOOS, runtime.GOARCH)
	platformOK, err := policy.PlatformSupported(plat)
	if err != nil {
		return err
	}
	_, ghErr := exec.LookPath("gh")
	hasGH := ghErr == nil

	var lock releaseLock
	if !latest {
		rawLock, err := os.ReadFile(filepath.Join(root, "release-lock.json"))
		if err != nil {
			return err
		}
		if err := json.Unmarshal(rawLock, &lock); err != nil {
			return err
		}
	} else if hasGH {
		out, err := exec.Command("gh", "api", fmt.Sprintf("repos/%s/releases?per_page=20", repoSlug)).Output()
		if err != nil {
			return err
		}
		lock, err = parseLatestRelease(out)
		if err != nil {
			return err
		}
	}

	pinValid := tagRe.MatchString(lock.Tag) && pinRe.MatchString(lock.ManifestSHA256)
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	localDir := filepath.Join(home, ".local")
	binDir := filepath.Join(localDir, "bin")
	parentSafe := isSafeParentDir(home, euid) && isSafeParentDir(localDir, euid) && isSafeParentDir(binDir, euid)

	precheck, err := policy.EvaluateInstallPrecheck(euid == 0, platformOK, hasGH, pinValid, parentSafe)
	if err != nil {
		return err
	}
	if precheck.Tag() == policy.InstallVerdictTagInstallRefuse {
		reason, _ := precheck.InstallRefuseReason()
		return errors.New(reason.String())
	}

	if err := os.MkdirAll(binDir, 0o700); err != nil {
		return err
	}
	target := filepath.Join(binDir, "comlink")
	targetExists := false
	targetSymlink := false
	if lst, err := os.Lstat(target); err == nil {
		targetExists = true
		targetSymlink = lst.Mode()&os.ModeSymlink != 0
	} else if !os.IsNotExist(err) {
		return err
	}
	preTarget, err := policy.EvaluateExistingTarget(targetExists, targetSymlink, true, true, reuse, upgrade)
	if err != nil {
		return err
	}
	if preTarget.Tag() == policy.TargetActionTagTargetRefuse {
		reason, _ := preTarget.TargetRefuseReason()
		return errors.New(reason.String())
	}

	stage, err := os.MkdirTemp(binDir, ".comlink-install-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)

	dl := exec.Command("gh", "release", "download", lock.Tag,
		"--repo", repoSlug, "--dir", stage,
		"--pattern", "SHA256SUMS",
		"--pattern", asset,
		"--pattern", "release.json",
		"--pattern", "THIRD_PARTY_NOTICES.txt")
	dl.Stdout = os.Stdout
	dl.Stderr = os.Stderr
	if err := dl.Run(); err != nil {
		return err
	}

	if err := verifyStage(stage, lock.ManifestSHA256, asset); err != nil {
		return err
	}
	stagedAsset := filepath.Join(stage, asset)
	if _, err := os.Lstat(target); err == nil {
		outcome, err := reuseOrUpgradeExisting(target, stagedAsset, reuse, upgrade, euid)
		if err != nil {
			return err
		}
		fmt.Printf("%s verified %s: %s; identity preserved, running calls uninterrupted.\n",
			strings.ToUpper(outcome[:1])+outcome[1:], lock.Tag, target)
		return nil
	}

	if err := os.Chmod(stagedAsset, 0o755); err != nil {
		return err
	}
	// Exclusive creation: never overwrite an existing client, even in a race.
	if err := os.Link(stagedAsset, target); err != nil {
		return err
	}
	notices := filepath.Join(binDir, "comlink-THIRD_PARTY_NOTICES.txt")
	if _, err := os.Stat(notices); os.IsNotExist(err) {
		_ = os.Link(filepath.Join(stage, "THIRD_PARTY_NOTICES.txt"), notices)
	}
	fmt.Printf("Installed %s: %s\nNext: %s setup\nThen: %s doctor\nNo enrollment, provider calls, or background services were started.\n",
		lock.Tag, target, target, target)
	return nil
}

func main() {
	upgrade := flag.Bool("upgrade", false, "atomically install the reviewed pin, retaining the previous executable")
	reuse := flag.Bool("reuse", false, "verify and reuse an already installed identical pinned handset")
	latest := flag.Bool("latest", false, "explicitly select newest non-draft release instead of repository pin")
	rootFlag := flag.String("root", "", "repository root containing release-lock.json (default: auto-detected)")
	flag.Parse()

	root, err := findRepoRoot(*rootFlag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Comlink installation refused: %v\n", err)
		os.Exit(1)
	}
	if err := runInstall(root, *reuse, *upgrade, *latest); err != nil {
		fmt.Fprintf(os.Stderr, "Comlink installation refused: %v\n", err)
		os.Exit(1)
	}
}
