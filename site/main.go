// Command site builds and verifies the static Comlink documentation site (https://comlink.fyi).
// Zero third-party packages and no network access required.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"
)

const briefPlaceholder = "{{AGENT_BRIEF}}"

var fontAssets = []string{
	"fonts/archivo-black.woff2",
	"fonts/archivo-black-OFL.txt",
	"fonts/instrument-sans.woff2",
	"fonts/instrument-sans-OFL.txt",
	"fonts/ibm-plex-mono-400.woff2",
	"fonts/ibm-plex-mono-500.woff2",
	"fonts/ibm-plex-mono-600.woff2",
	"fonts/ibm-plex-mono-OFL.txt",
}

var staticAssets = append([]string{
	"engineering.html",
	"fonts.css",
	"tokens.css",
	"shell.css",
	"blueprint.css",
	"identity.css",
	"style.css",
	"ecosystem.js",
	"identity.js",
	"site.js",
	"engineering-ui.js",
	"favicon.ico",
	"favicon.png",
	"favicon.svg",
	"vercel.json",
}, fontAssets...)

var cssAssets = []string{
	"fonts.css",
	"tokens.css",
	"shell.css",
	"blueprint.css",
	"identity.css",
	"style.css",
}

var textAssets = []string{
	"engineering.html",
	"fonts.css",
	"tokens.css",
	"shell.css",
	"blueprint.css",
	"identity.css",
	"style.css",
	"ecosystem.js",
	"identity.js",
	"site.js",
	"engineering-ui.js",
	"favicon.svg",
	"vercel.json",
	"fonts/archivo-black-OFL.txt",
	"fonts/instrument-sans-OFL.txt",
	"fonts/ibm-plex-mono-OFL.txt",
}

var requiredIndexIDs = []string{
	"copy-agent-brief",
	"agent-brief-text",
	"copy-status",
	"main",
	"circuit",
	"inspector",
	"loop",
	"guide",
}

var requiredEngineeringPlates = []string{
	"cat-com-001",
	"cat-com-002",
	"cat-com-003",
	"cat-com-004",
}

var (
	cssImportRE   = regexp.MustCompile(`(?i)@import\b`)
	cssURLRE      = regexp.MustCompile(`(?i)(?:url|src|image|image-set)\s*\(`)
	cssURLCallRE  = regexp.MustCompile(`(?i)(url|src|image|image-set)\s*\(([^)]*)\)`)
	fontSelfURLRE = regexp.MustCompile(`^"(?:\./)?fonts/[a-z0-9-]+\.woff2"$`)
	privateRE     = regexp.MustCompile(
		`(?i)(?:\b(?:10(?:\.\d{1,3}){3}|192\.168(?:\.\d{1,3}){2}|` +
			`172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2}|` +
			`100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])(?:\.\d{1,3}){2})\b|` +
			`/Users/|/private/tmp/|/root/|/etc/|/var/lib/|origin\.cursor\.com|` +
			`\b(?:Neo[01]|Somerville|meshd|tailnet|mother-signed|Ada)\b)`,
	)
	forbiddenPublicRE = regexp.MustCompile(
		`(?i)(?:\.\./shared/|/tmp/|~/repos/|origin-comlink|deploy/public/rate-limits\.md|\bElora\b)`,
	)
	placeholderRE      = regexp.MustCompile(`\{\{[A-Z_]+\}\}`)
	mediaTagRE         = regexp.MustCompile(`(?i)<(?:img|video|audio|canvas|iframe|object|embed|picture)\b`)
	htmlIDRE           = regexp.MustCompile(`\sid="([^"]+)"`)
	engMetaDescRE      = regexp.MustCompile(`(?i)<meta\b[^>]*name=["']description["'][^>]*content=["'][^"']+["']`)
	engCanonicalRE     = regexp.MustCompile(`(?i)<link\b[^>]*rel=["']canonical["'][^>]*href=["']https://comlink\.fyi/engineering\.html["']`)
	engZeroKnowledgeRE = regexp.MustCompile(`(?i)\bzero-knowledge\b`)
	engMockBriefRE     = regexp.MustCompile(`(?i)\bid=["']agent-brief["']|data-eco-brief-open`)
	engTagRE           = regexp.MustCompile(`(?i)<(script|link)\b([^>]*)>`)
	canonicalAttrRE    = regexp.MustCompile(`(?i)\brel=["']canonical["']`)
	externalRefAttrRE  = regexp.MustCompile(`(?i)\b(?:src|href)=["']https?:`)
)

type options struct {
	check    bool
	siteRoot string
	outDir   string
	brief    string
}

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "comlink-site:", err)
		os.Exit(1)
	}
}

func run(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("comlink-site", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var opt options
	fs.BoolVar(&opt.check, "check", false, "verify templates, assets, privacy guardrails, and vercel.json without writing dist/")
	fs.StringVar(&opt.siteRoot, "site", "", "path to site directory (default: auto-detected site/)")
	fs.StringVar(&opt.outDir, "out", "", "output directory for built assets (default: <site>/dist)")
	fs.StringVar(&opt.brief, "brief", "", "path to canonical AGENT.md (default: <site>/../AGENT.md)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}

	root, err := resolveSiteRoot(opt.siteRoot)
	if err != nil {
		return err
	}
	opt.siteRoot = root
	if opt.outDir == "" {
		opt.outDir = filepath.Join(root, "dist")
	}
	if opt.brief == "" {
		opt.brief = filepath.Join(filepath.Dir(root), "AGENT.md")
	}
	return execute(opt, stdout)
}

func resolveSiteRoot(explicit string) (string, error) {
	if explicit != "" {
		abs, err := filepath.Abs(explicit)
		if err != nil {
			return "", err
		}
		if !isSiteRoot(abs) {
			return "", fmt.Errorf("not a Comlink site root: %s", abs)
		}
		return abs, nil
	}
	if cwd, err := os.Getwd(); err == nil {
		for _, cand := range []string{
			cwd,
			filepath.Join(cwd, "site"),
			filepath.Join(cwd, "..", "site"),
		} {
			if isSiteRoot(cand) {
				return filepath.Abs(cand)
			}
		}
	}
	return "", errors.New("could not locate Comlink site directory; pass -site")
}

func isSiteRoot(dir string) bool {
	for _, probe := range []string{"index.html", "engineering.html", "style.css", "vercel.json"} {
		info, err := os.Stat(filepath.Join(dir, probe))
		if err != nil || info.IsDir() {
			return false
		}
	}
	return true
}

func execute(opt options, stdout io.Writer) error {
	briefBytes, err := os.ReadFile(opt.brief)
	if err != nil {
		return fmt.Errorf("read canonical AGENT.md: %w", err)
	}
	if len(bytes.TrimSpace(briefBytes)) == 0 {
		return errors.New("canonical AGENT.md is empty")
	}
	if !utf8.Valid(briefBytes) {
		return errors.New("canonical AGENT.md is not valid UTF-8")
	}
	briefText := string(briefBytes)

	tmplBytes, err := os.ReadFile(filepath.Join(opt.siteRoot, "index.html"))
	if err != nil {
		return fmt.Errorf("read index.html: %w", err)
	}
	if !utf8.Valid(tmplBytes) {
		return errors.New("index.html is not valid UTF-8")
	}
	tmpl := string(tmplBytes)
	if count := strings.Count(tmpl, briefPlaceholder); count != 1 {
		return fmt.Errorf("expected exactly 1 %s placeholder in index.html, found %d", briefPlaceholder, count)
	}
	renderedIndex := strings.Replace(tmpl, briefPlaceholder, html.EscapeString(briefText), 1)

	if err := validateIndexHTML(renderedIndex); err != nil {
		return err
	}
	if err := validateTextPrivacy("index.html", renderedIndex); err != nil {
		return err
	}
	if err := validateTextPrivacy("agents.md", briefText); err != nil {
		return err
	}

	for _, name := range cssAssets {
		raw, err := os.ReadFile(filepath.Join(opt.siteRoot, name))
		if err != nil {
			return fmt.Errorf("read %s: %w", name, err)
		}
		if err := validateCSSBytes(name, raw); err != nil {
			return err
		}
	}

	for _, name := range textAssets {
		raw, err := os.ReadFile(filepath.Join(opt.siteRoot, name))
		if err != nil {
			return fmt.Errorf("read %s: %w", name, err)
		}
		if !utf8.Valid(raw) {
			return fmt.Errorf("%s is not valid UTF-8", name)
		}
		text := string(raw)
		if err := validateTextPrivacy(name, text); err != nil {
			return err
		}
		if name == "engineering.html" {
			if err := validateEngineeringHTML(text); err != nil {
				return err
			}
		}
	}

	if err := checkVercelJSON(filepath.Join(opt.siteRoot, "vercel.json")); err != nil {
		return err
	}
	rootVercel := filepath.Join(filepath.Dir(opt.siteRoot), "vercel.json")
	if _, err := os.Stat(rootVercel); err == nil {
		if err := checkVercelJSON(rootVercel); err != nil {
			return fmt.Errorf("root vercel.json: %w", err)
		}
	}

	for _, name := range staticAssets {
		info, err := os.Stat(filepath.Join(opt.siteRoot, name))
		if err != nil {
			return fmt.Errorf("missing required asset %s: %w", name, err)
		}
		if info.IsDir() || info.Size() == 0 {
			return fmt.Errorf("required asset %s must be a non-empty file", name)
		}
	}

	if opt.check {
		fmt.Fprintf(stdout, "Checked Comlink site (%d static assets + index.html + agents.md)\n", len(staticAssets))
		return nil
	}

	if err := writeDist(opt.siteRoot, opt.outDir, renderedIndex, briefBytes); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Built %s (%d files)\n", opt.outDir, len(staticAssets)+2)
	return nil
}

func validateTextPrivacy(name, text string) error {
	if m := privateRE.FindString(text); m != "" {
		return fmt.Errorf("private infrastructure pattern %q found in %s", m, name)
	}
	if m := forbiddenPublicRE.FindString(text); m != "" {
		return fmt.Errorf("forbidden public reference %q found in %s", m, name)
	}
	return nil
}

func validateCSSBytes(name string, raw []byte) error {
	if bytes.ContainsRune(raw, '\\') {
		return fmt.Errorf("CSS escapes are not allowed in %s", name)
	}
	if cssImportRE.Match(raw) {
		return fmt.Errorf("%s contains @import", name)
	}
	if filepath.Base(name) == "fonts.css" {
		if !cssURLRE.Match(raw) {
			return nil
		}
		matches := cssURLCallRE.FindAllSubmatch(raw, -1)
		if len(matches) != len(cssURLRE.FindAll(raw, -1)) {
			return fmt.Errorf("%s contains malformed CSS url/image function", name)
		}
		for _, m := range matches {
			fn := strings.ToLower(string(m[1]))
			arg := strings.TrimSpace(string(m[2]))
			if fn != "url" || !fontSelfURLRE.MatchString(arg) {
				return fmt.Errorf("%s references an unapproved CSS url/image function: %s", name, string(m[0]))
			}
		}
		return nil
	}
	if cssURLRE.Match(raw) {
		return fmt.Errorf("%s references an unapproved CSS url/image function", name)
	}
	return nil
}

func validateIndexHTML(rendered string) error {
	if placeholderRE.MatchString(rendered) {
		return errors.New("rendered index.html contains unresolved template placeholder")
	}
	if strings.Contains(rendered, "/_next/") {
		return errors.New("rendered index.html contains unexpected /_next/ asset reference")
	}
	if mediaTagRE.MatchString(rendered) {
		return errors.New("rendered index.html contains unapproved media tag")
	}
	if engZeroKnowledgeRE.MatchString(rendered) {
		return errors.New("index.html must describe Comlink circuits as end-to-end encrypted, not zero-knowledge")
	}
	for _, ref := range []string{
		`href="./fonts.css"`,
		`href="./tokens.css"`,
		`href="./shell.css"`,
		`href="./identity.css"`,
		`href="./style.css"`,
		`src="./ecosystem.js"`,
		`src="./identity.js"`,
		`src="./site.js"`,
	} {
		if !strings.Contains(rendered, ref) {
			return fmt.Errorf("rendered index.html missing required asset reference %s", ref)
		}
	}
	counts := map[string]int{}
	for _, m := range htmlIDRE.FindAllStringSubmatch(rendered, -1) {
		counts[m[1]]++
		if counts[m[1]] > 1 {
			return fmt.Errorf("duplicate HTML id %q in index.html", m[1])
		}
	}
	for _, id := range requiredIndexIDs {
		if counts[id] != 1 {
			return fmt.Errorf("index.html missing required element id %q", id)
		}
	}
	return nil
}

func validateEngineeringHTML(text string) error {
	if !strings.Contains(text, `data-root="."`) || !strings.Contains(text, `data-project="comlink"`) {
		return errors.New(`engineering.html must bind data-root="." and data-project="comlink"`)
	}
	for _, asset := range []string{"./fonts.css", "./tokens.css", "./shell.css", "./blueprint.css", "./identity.css", "./ecosystem.js", "./identity.js", "./engineering-ui.js"} {
		if !strings.Contains(text, asset) {
			return fmt.Errorf("engineering.html missing production asset reference %s", asset)
		}
	}
	if !engMetaDescRE.MatchString(text) {
		return errors.New("engineering.html must include a meta description")
	}
	if !engCanonicalRE.MatchString(text) {
		return errors.New("engineering.html must include canonical link https://comlink.fyi/engineering.html")
	}
	if engZeroKnowledgeRE.MatchString(text) {
		return errors.New("engineering.html must describe Comlink circuits as end-to-end encrypted, not zero-knowledge")
	}
	if engMockBriefRE.MatchString(text) {
		return errors.New("engineering.html contains unused mock brief modal markup")
	}
	for _, m := range engTagRE.FindAllStringSubmatch(text, -1) {
		tag := strings.ToLower(m[1])
		attrs := m[2]
		if tag == "link" && canonicalAttrRE.MatchString(attrs) {
			continue
		}
		if externalRefAttrRE.MatchString(attrs) {
			return errors.New("engineering.html must not load external script or stylesheet URLs")
		}
	}
	seenIDs := map[string]bool{}
	for _, m := range htmlIDRE.FindAllStringSubmatch(text, -1) {
		if seenIDs[m[1]] {
			return fmt.Errorf("duplicate HTML id %q in engineering.html", m[1])
		}
		seenIDs[m[1]] = true
	}
	if !seenIDs["loop"] {
		return errors.New(`engineering.html missing required element id "loop"`)
	}
	for _, plate := range requiredEngineeringPlates {
		if !strings.Contains(text, fmt.Sprintf(`data-bp-id="%s"`, plate)) {
			return fmt.Errorf("engineering.html missing blueprint plate %s", plate)
		}
	}
	return nil
}

func checkVercelJSON(path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if !utf8.Valid(raw) {
		return fmt.Errorf("%s is not valid UTF-8", path)
	}
	var doc struct {
		BuildCommand    string `json:"buildCommand"`
		OutputDirectory string `json:"outputDirectory"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&doc); err != nil {
		return fmt.Errorf("invalid vercel.json (%s): %w", path, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return fmt.Errorf("unexpected trailing data in %s", path)
	}
	if len(doc.BuildCommand) > 256 {
		return fmt.Errorf("buildCommand in %s exceeds Vercel 256-char limit (%d)", path, len(doc.BuildCommand))
	}
	if doc.OutputDirectory == "" {
		return fmt.Errorf("outputDirectory missing in %s", path)
	}
	return nil
}

func writeDist(siteRoot, outDir, renderedIndex string, briefBytes []byte) error {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}
	allowedTop := map[string]struct{}{
		"index.html":    {},
		"agents.md":     {},
		"fonts":         {},
		"comlink.css":   {},
		"comlink-ui.js": {},
	}
	allowedFonts := map[string]struct{}{}
	for _, name := range staticAssets {
		if strings.HasPrefix(name, "fonts/") {
			allowedFonts[strings.TrimPrefix(name, "fonts/")] = struct{}{}
		} else {
			allowedTop[name] = struct{}{}
		}
	}
	entries, err := os.ReadDir(outDir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if _, ok := allowedTop[entry.Name()]; !ok || entry.Type()&os.ModeSymlink != 0 {
			return errors.New("use a clean output directory for the static site")
		}
		if entry.Name() == "comlink.css" || entry.Name() == "comlink-ui.js" {
			if err := os.Remove(filepath.Join(outDir, entry.Name())); err != nil {
				return err
			}
		}
	}
	if fontEntries, err := os.ReadDir(filepath.Join(outDir, "fonts")); err == nil {
		for _, fe := range fontEntries {
			if _, ok := allowedFonts[fe.Name()]; !ok || fe.Type()&os.ModeSymlink != 0 {
				return errors.New("use a clean output directory for the static site")
			}
		}
	}
	if err := os.WriteFile(filepath.Join(outDir, "index.html"), []byte(renderedIndex), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(outDir, "agents.md"), briefBytes, 0o644); err != nil {
		return err
	}
	for _, name := range staticAssets {
		if err := copyFile(filepath.Join(siteRoot, name), filepath.Join(outDir, name)); err != nil {
			return err
		}
	}
	return nil
}

func copyFile(src, dst string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}
