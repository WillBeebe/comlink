// Command build builds an immutable candidate client release; pin only after publication.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/WillBeebe/comlink/scripts/internal/clientrelease"
)

func hashFilesParallel(dir string, names []string) ([]string, error) {
	digests := make([]string, len(names))
	errs := make([]error, len(names))
	var wg sync.WaitGroup
	for i, name := range names {
		wg.Add(1)
		go func(idx int, filename string) {
			defer wg.Done()
			digest, err := clientrelease.SHA256File(filepath.Join(dir, filename))
			digests[idx] = digest
			errs[idx] = err
		}(i, name)
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return digests, nil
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
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			if st, err := os.Stat(filepath.Join(dir, "cmd", "comlink")); err == nil && st.IsDir() {
				return dir, nil
			}
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", errors.New("could not locate Comlink repository root")
		}
		dir = parent
	}
}

func buildRelease(root, version, outDir string) error {
	meta, notices, err := clientrelease.Prepare(root, version)
	if err != nil {
		return err
	}
	absOut, err := filepath.Abs(outDir)
	if err != nil {
		return err
	}
	if _, err := os.Stat(absOut); err == nil {
		return fmt.Errorf("output directory already exists: %s", absOut)
	}
	if err := os.MkdirAll(filepath.Dir(absOut), 0o755); err != nil {
		return err
	}
	if err := os.Mkdir(absOut, 0o755); err != nil {
		return err
	}

	if err := os.WriteFile(filepath.Join(absOut, "THIRD_PARTY_NOTICES.txt"), notices, 0o644); err != nil {
		return err
	}

	if err := meta.BuildTargets(root, absOut, clientrelease.ReleaseTargets); err != nil {
		return err
	}
	metaBytes, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(absOut, "release.json"), append(metaBytes, '\n'), 0o644); err != nil {
		return err
	}

	entries, err := os.ReadDir(absOut)
	if err != nil {
		return err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.Name() != "SHA256SUMS" {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	digests, err := hashFilesParallel(absOut, names)
	if err != nil {
		return err
	}
	var sums strings.Builder
	for i, name := range names {
		sums.WriteString(digests[i] + "  " + name + "\n")
	}
	sumsPath := filepath.Join(absOut, "SHA256SUMS")
	if err := os.WriteFile(sumsPath, []byte(sums.String()), 0o644); err != nil {
		return err
	}
	pin, err := clientrelease.SHA256File(sumsPath)
	if err != nil {
		return err
	}
	lockBytes, err := json.MarshalIndent(clientrelease.Lock{Tag: "v" + version, ManifestSHA256: pin}, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(absOut, "candidate-release-lock.json"), append(lockBytes, '\n'), 0o644); err != nil {
		return err
	}

	summary, err := json.Marshal(map[string]any{
		"manifest_sha256": pin,
		"artifacts":       meta.Artifacts,
	})
	if err != nil {
		return err
	}
	fmt.Println(string(summary))
	return nil
}

func main() {
	version := flag.String("version", "", "Explicit semver version (e.g. 1.2.3 or 1.2.3-beta.1)")
	out := flag.String("out", "", "Output directory (must not exist)")
	rootFlag := flag.String("root", "", "Repository root (default: auto-detected)")
	flag.Parse()

	if *version == "" || *out == "" {
		fmt.Fprintln(os.Stderr, "usage: build --version <semver> --out <dir>")
		os.Exit(2)
	}
	root, err := findRepoRoot(*rootFlag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "build failed: %v\n", err)
		os.Exit(1)
	}
	if err := buildRelease(root, *version, *out); err != nil {
		fmt.Fprintf(os.Stderr, "build failed: %v\n", err)
		os.Exit(1)
	}
}
