// Command check-docs verifies documentation link integrity, portable paths, and binary parity for Comlink.
package main

import (
	"bufio"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/WillBeebe/comlink/scripts/policy"
)

var (
	excludedParts = map[string]bool{
		".git":         true,
		"node_modules": true,
		"third_party":  true,
		"_build":       true,
		"deps":         true,
		"dist":         true,
	}
	linkRe = regexp.MustCompile(`\[[^\]]*\]\(([^)]+)\)`)
)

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
			if st, err := os.Stat(filepath.Join(dir, "cmd")); err == nil && st.IsDir() {
				return dir, nil
			}
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", fmt.Errorf("could not locate Comlink repository root")
		}
		dir = parent
	}
}

func iterMarkdownFiles(root string) ([]string, error) {
	var out []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path == root {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		for _, part := range strings.Split(filepath.ToSlash(rel), "/") {
			if excludedParts[part] {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
		}
		if !d.IsDir() && strings.HasSuffix(d.Name(), ".md") {
			out = append(out, path)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(out)
	return out, nil
}

func isWithinRoot(root, resolved string) bool {
	rel, err := filepath.Rel(root, resolved)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func classifyLink(root, fileDir, rawTarget string) policy.DocLinkKind {
	target := strings.TrimSpace(strings.SplitN(strings.TrimSpace(rawTarget), "#", 2)[0])
	if target == "" || strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") || strings.HasPrefix(target, "mailto:") {
		return policy.DocLinkKindLinkExternalOrAnchor
	}
	resolved, err := filepath.Abs(filepath.Join(fileDir, target))
	if err != nil {
		return policy.DocLinkKindLinkLocalOutsideRepo
	}
	if real, err := filepath.EvalSymlinks(resolved); err == nil {
		resolved = real
	}
	if !isWithinRoot(root, resolved) {
		return policy.DocLinkKindLinkLocalOutsideRepo
	}
	if _, err := os.Stat(resolved); err != nil {
		return policy.DocLinkKindLinkLocalMissingInRepo
	}
	return policy.DocLinkKindLinkLocalExists
}

func checkLinks(root string, mds []string) ([]string, error) {
	realRoot := root
	if r, err := filepath.EvalSymlinks(root); err == nil {
		realRoot = r
	}
	var errs []string
	for _, f := range mds {
		relSrc, err := filepath.Rel(root, f)
		if err != nil {
			return nil, err
		}
		relSrc = filepath.ToSlash(relSrc)
		file, err := os.Open(f)
		if err != nil {
			return nil, err
		}
		scanner := bufio.NewScanner(file)
		scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
		lineNo := 0
		for scanner.Scan() {
			lineNo++
			line := scanner.Text()
			for _, m := range linkRe.FindAllStringSubmatch(line, -1) {
				rawTarget := strings.TrimSpace(m[1])
				kind := classifyLink(realRoot, filepath.Dir(f), rawTarget)
				verdict, err := policy.EvaluateDocLink(kind)
				if err != nil {
					_ = file.Close()
					return nil, err
				}
				if verdict == policy.DocLinkVerdictDocLinkBroken {
					errs = append(errs, fmt.Sprintf("broken link: %s:%d -> %s", relSrc, lineNo, rawTarget))
				}
			}
		}
		scanErr := scanner.Err()
		_ = file.Close()
		if scanErr != nil {
			return nil, scanErr
		}
	}
	return errs, nil
}

func checkScratchPaths(root string, mds []string) ([]string, error) {
	var errs []string
	for _, f := range mds {
		rel, err := filepath.Rel(root, f)
		if err != nil {
			return nil, err
		}
		rel = filepath.ToSlash(rel)
		raw, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		lines := strings.Split(string(raw), "\n")
		for idx, line := range lines {
			if strings.Contains(line, "/private/tmp/") || strings.Contains(line, "file://") {
				errs = append(errs, fmt.Sprintf("non-portable path: %s:%d", rel, idx+1))
			}
		}
	}
	return errs, nil
}

func checkBinaries(root string) ([]string, error) {
	archPath := filepath.Join(root, "docs", "ARCHITECTURE.md")
	raw, err := os.ReadFile(archPath)
	if os.IsNotExist(err) {
		return []string{"missing docs/ARCHITECTURE.md"}, nil
	}
	if err != nil {
		return nil, err
	}
	text := string(raw)
	entries, err := os.ReadDir(filepath.Join(root, "cmd"))
	if err != nil {
		return nil, err
	}
	binSet := map[string]bool{}
	for _, entry := range entries {
		if entry.IsDir() && !strings.HasPrefix(entry.Name(), ".") {
			binSet[entry.Name()] = true
		}
	}
	if _, err := os.Stat(filepath.Join(root, "exchange", "mix.exs")); err == nil {
		binSet["comlink_switch"] = true
	}
	bins := make([]string, 0, len(binSet))
	for b := range binSet {
		bins = append(bins, b)
	}
	sort.Strings(bins)
	var errs []string
	for _, b := range bins {
		if !strings.Contains(text, b) {
			errs = append(errs, fmt.Sprintf("undocumented binary in docs/ARCHITECTURE.md: %s", b))
		}
	}
	return errs, nil
}

func run(root string, strict bool, stdout io.Writer) (int, error) {
	mds, err := iterMarkdownFiles(root)
	if err != nil {
		return 1, err
	}
	linkErrs, err := checkLinks(root, mds)
	if err != nil {
		return 1, err
	}
	scratchErrs, err := checkScratchPaths(root, mds)
	if err != nil {
		return 1, err
	}
	binErrs, err := checkBinaries(root)
	if err != nil {
		return 1, err
	}
	errs := make([]string, 0, len(linkErrs)+len(scratchErrs)+len(binErrs))
	errs = append(errs, linkErrs...)
	errs = append(errs, scratchErrs...)
	errs = append(errs, binErrs...)

	fmt.Fprintf(stdout, "Checked %d markdown files; issues=%d\n", len(mds), len(errs))
	limit := len(errs)
	if limit > 50 {
		limit = 50
	}
	for _, e := range errs[:limit] {
		fmt.Fprintf(stdout, "  - %s\n", e)
	}
	gate, err := policy.EvaluateDocsGate(strict, len(errs) > 0)
	if err != nil {
		return 1, err
	}
	if gate == policy.GateVerdictGateFail {
		return 1, nil
	}
	return 0, nil
}

func main() {
	strict := flag.Bool("strict", false, "Fail on any link, scratch path, or binary parity error")
	rootFlag := flag.String("root", "", "Repository root (default: auto-detected)")
	flag.Parse()

	root, err := findRepoRoot(*rootFlag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "check-docs: %v\n", err)
		os.Exit(1)
	}
	code, err := run(root, *strict, os.Stdout)
	if err != nil {
		fmt.Fprintf(os.Stderr, "check-docs: %v\n", err)
		os.Exit(1)
	}
	os.Exit(code)
}
