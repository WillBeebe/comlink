// Package clientrelease applies the same build policy and flags to local
// handset installs and multi-platform releases.
package clientrelease

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/WillBeebe/comlink/internal/clientversion"
	"github.com/WillBeebe/comlink/scripts/policy"
)

var (
	semverRe  = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(?:-beta\.[0-9]+)?$`)
	replaceRe = regexp.MustCompile(`(?m)^\s*replace\s+`)
	nexumRe   = regexp.MustCompile(`(?m)^\s*github\.com/WillBeebe/nexum/v3\s+(v[^\s]+)`)
	noticeSet = map[string]bool{
		"LICENSE":     true,
		"LICENSE.TXT": true,
		"LICENSE.MD":  true,
		"COPYING":     true,
		"NOTICE":      true,
		"NOTICE.TXT":  true,
		"AUTHORS":     true,
	}
)

type Metadata struct {
	clientversion.Protocol
	Artifacts                  map[string]string `json:"artifacts"`
	ClientOnlyCommands         bool              `json:"client_only_commands"`
	EventVersion               int               `json:"event_version"`
	GoVersion                  string            `json:"go_version"`
	NexumVersion               string            `json:"nexum_version"`
	PrivateBeta                bool              `json:"private_beta"`
	SourceBuildRequiresPrivate bool              `json:"source_build_requires_private_nex"`
	Version                    string            `json:"version"`
}

type Lock struct {
	Tag            string `json:"tag"`
	ManifestSHA256 string `json:"manifest_sha256"`
}

func parseGoMod(gomod string) (hasReplace bool, nexumVersion string) {
	hasReplace = replaceRe.MatchString(gomod)
	if m := nexumRe.FindStringSubmatch(gomod); len(m) == 2 {
		nexumVersion = m[1]
	}
	return hasReplace, nexumVersion
}

func SHA256File(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func buildEnv(extra ...string) []string {
	base := make([]string, 0, len(os.Environ())+3+len(extra))
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "CGO_ENABLED=") || strings.HasPrefix(kv, "GOWORK=") || strings.HasPrefix(kv, "GOFLAGS=") {
			continue
		}
		base = append(base, kv)
	}
	base = append(base, "CGO_ENABLED=0", "GOWORK=off", "GOFLAGS=-mod=readonly -p=2")
	base = append(base, extra...)
	return base
}

func runGoOutput(root string, env []string, args ...string) (string, error) {
	cmd := exec.Command("go", args...)
	cmd.Dir = root
	cmd.Env = env
	out, err := cmd.Output()
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return "", fmt.Errorf("go %s failed: %w\n%s", strings.Join(args, " "), err, string(exitErr.Stderr))
		}
		return "", fmt.Errorf("go %s failed: %w", strings.Join(args, " "), err)
	}
	return string(out), nil
}

func collectNotices(modulesOutput string) (string, bool, error) {
	lines := strings.Split(modulesOutput, "\n")
	seen := map[string]bool{}
	unique := make([]string, 0, len(lines))
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "github.com/WillBeebe/comlink|") || seen[line] {
			continue
		}
		seen[line] = true
		unique = append(unique, line)
	}
	sort.Strings(unique)

	var sb strings.Builder
	sb.WriteString("Third-party dependencies of the Comlink client.\n")
	for _, line := range unique {
		parts := strings.SplitN(line, "|", 2)
		if len(parts) != 2 {
			continue
		}
		name, folder := parts[0], parts[1]
		entries, err := os.ReadDir(folder)
		if err != nil {
			return "", false, fmt.Errorf("read module dir %s: %w", folder, err)
		}
		var noticeFiles []string
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			if noticeSet[strings.ToUpper(entry.Name())] {
				noticeFiles = append(noticeFiles, entry.Name())
			}
		}
		if len(noticeFiles) == 0 {
			return "", false, fmt.Errorf("missing notices for %s", name)
		}
		sort.Strings(noticeFiles)
		sb.WriteString("\n===== " + name + " =====\n")
		for _, nf := range noticeFiles {
			body, err := os.ReadFile(filepath.Join(folder, nf))
			if err != nil {
				return "", false, err
			}
			sb.WriteString("\n" + nf + "\n")
			sb.Write(body)
		}
	}
	return sb.String(), true, nil
}

// Prepare refuses local replacements before any build or output writes.
func Prepare(root, version string) (Metadata, []byte, error) {
	gomodBytes, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		return Metadata{}, nil, err
	}
	hasReplace, nexumVersion := parseGoMod(string(gomodBytes))
	semverOK := semverRe.MatchString(version)

	// Fast-fail Fari build policy before creating directories or invoking go build.
	verdict, err := policy.EvaluateReleaseBuild(semverOK, hasReplace, nexumVersion != "", true)
	if err != nil {
		return Metadata{}, nil, err
	}
	if verdict.Tag() == policy.BuildVerdictTagBuildRefuse {
		reason, _ := verdict.BuildRefuseReason()
		return Metadata{}, nil, errors.New(reason.String())
	}

	env := buildEnv()
	modules, err := runGoOutput(root, env, "list", "-buildvcs=false", "-deps", "-f", "{{if .Module}}{{.Module.Path}}|{{.Module.Dir}}{{end}}", "./cmd/comlink")
	if err != nil {
		return Metadata{}, nil, err
	}
	noticesText, noticesOK, noticeErr := collectNotices(modules)
	verdict, err = policy.EvaluateReleaseBuild(semverOK, hasReplace, nexumVersion != "", noticesOK)
	if err != nil {
		return Metadata{}, nil, err
	}
	if verdict.Tag() == policy.BuildVerdictTagBuildRefuse {
		if noticeErr != nil {
			return Metadata{}, nil, noticeErr
		}
		reason, _ := verdict.BuildRefuseReason()
		return Metadata{}, nil, errors.New(reason.String())
	}
	goVer, err := runGoOutput(root, env, "version")
	if err != nil {
		return Metadata{}, nil, err
	}
	meta := Metadata{
		Protocol:                   clientversion.Current(version).Protocol,
		Version:                    version,
		EventVersion:               1,
		ClientOnlyCommands:         true,
		NexumVersion:               nexumVersion,
		GoVersion:                  strings.TrimSpace(goVer),
		Artifacts:                  map[string]string{},
		PrivateBeta:                false,
		SourceBuildRequiresPrivate: false,
	}
	return meta, []byte(noticesText), nil
}

// Build compiles one target and records the exact artifact hash.
func (m Metadata) Build(root, dir, system, arch string) error {
	name := fmt.Sprintf("comlink-%s-%s", system, arch)
	target := filepath.Join(dir, name)
	cmd := exec.Command("go", "build", "-mod=readonly", "-trimpath", "-buildvcs=false",
		"-ldflags=-s -w -X main.version="+m.Version, "-o", target, "./cmd/comlink")
	cmd.Dir = root
	cmd.Env = buildEnv("GOOS="+system, "GOARCH="+arch)
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("build %s: %w", name, err)
	}
	digest, err := SHA256File(target)
	if err != nil {
		return err
	}
	m.Artifacts[name] = digest
	return nil
}
