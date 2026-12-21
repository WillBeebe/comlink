// Package clientrelease applies the same build policy and flags to local
// handset installs and multi-platform releases.
package clientrelease

import (
	"bytes"
	"context"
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
	"sync"

	"github.com/WillBeebe/comlink/internal/clientversion"
	"github.com/WillBeebe/comlink/scripts/policy"
)

// Target identifies one OS/architecture pair for client release compilation.
type Target struct {
	GOOS   string
	GOARCH string
}

// ReleaseTargets is the canonical deterministic target matrix for client releases.
var ReleaseTargets = []Target{
	{GOOS: "linux", GOARCH: "amd64"},
	{GOOS: "linux", GOARCH: "arm64"},
	{GOOS: "darwin", GOARCH: "amd64"},
	{GOOS: "darwin", GOARCH: "arm64"},
}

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
	artifactsMu                *sync.Mutex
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
	override := map[string]bool{
		"CGO_ENABLED": true,
		"GOWORK":      true,
		"GOFLAGS":     true,
	}
	for _, kv := range extra {
		if k, _, ok := strings.Cut(kv, "="); ok {
			override[k] = true
		}
	}
	base := make([]string, 0, len(os.Environ())+3+len(extra))
	for _, kv := range os.Environ() {
		if k, _, ok := strings.Cut(kv, "="); ok && override[k] {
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
		artifactsMu:                &sync.Mutex{},
	}
	return meta, []byte(noticesText), nil
}

type targetBuildResult struct {
	name   string
	digest string
	output []byte
	err    error
}

func (m Metadata) compileTarget(ctx context.Context, root, dir, system, arch string) (string, string, []byte, error) {
	name := fmt.Sprintf("comlink-%s-%s", system, arch)
	target := filepath.Join(dir, name)
	cmd := exec.CommandContext(ctx, "go", "build", "-mod=readonly", "-trimpath", "-buildvcs=false",
		"-ldflags=-s -w -X main.version="+m.Version, "-o", target, "./cmd/comlink")
	cmd.Dir = root
	cmd.Env = buildEnv("GOOS="+system, "GOARCH="+arch)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		return name, "", out.Bytes(), fmt.Errorf("build %s: %w", name, err)
	}
	digest, err := SHA256File(target)
	if err != nil {
		return name, "", out.Bytes(), err
	}
	return name, digest, out.Bytes(), nil
}

// Build compiles one target and records the exact artifact hash.
func (m Metadata) Build(root, dir, system, arch string) error {
	name, digest, output, err := m.compileTarget(context.Background(), root, dir, system, arch)
	if len(output) > 0 {
		_, _ = os.Stderr.Write(output)
	}
	if err != nil {
		return err
	}
	if m.artifactsMu != nil {
		m.artifactsMu.Lock()
		defer m.artifactsMu.Unlock()
	}
	m.Artifacts[name] = digest
	return nil
}

// BuildTargets compiles all targets concurrently and records artifact hashes
// and build output in deterministic target order with zero data races.
func (m *Metadata) BuildTargets(root, dir string, targets []Target) error {
	return m.buildTargetsWith(targets, func(ctx context.Context, t Target) (string, string, []byte, error) {
		return m.compileTarget(ctx, root, dir, t.GOOS, t.GOARCH)
	})
}

func (m *Metadata) buildTargetsWith(targets []Target, buildFn func(context.Context, Target) (string, string, []byte, error)) error {
	if len(targets) == 0 {
		return nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	results := make([]targetBuildResult, len(targets))
	var wg sync.WaitGroup
	for i, tgt := range targets {
		wg.Add(1)
		go func(idx int, t Target) {
			defer wg.Done()
			name, digest, output, err := buildFn(ctx, t)
			if err != nil {
				cancel()
			}
			results[idx] = targetBuildResult{
				name:   name,
				digest: digest,
				output: output,
				err:    err,
			}
		}(i, tgt)
	}
	wg.Wait()

	if m.artifactsMu != nil {
		m.artifactsMu.Lock()
		defer m.artifactsMu.Unlock()
	}
	if m.Artifacts == nil {
		m.Artifacts = make(map[string]string, len(targets))
	}

	var primaryErrs []error
	var canceledErrs []error
	for _, res := range results {
		if len(res.output) > 0 {
			_, _ = os.Stderr.Write(res.output)
		}
		if res.err != nil {
			if errors.Is(res.err, context.Canceled) {
				canceledErrs = append(canceledErrs, res.err)
			} else {
				primaryErrs = append(primaryErrs, res.err)
			}
		}
	}
	if len(primaryErrs) > 0 {
		return errors.Join(primaryErrs...)
	}
	if len(canceledErrs) > 0 {
		return errors.Join(canceledErrs...)
	}
	for _, res := range results {
		m.Artifacts[res.name] = res.digest
	}
	return nil
}
