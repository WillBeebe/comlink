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

	"github.com/WillBeebe/comlink/site/internal/callpillars"
	"github.com/WillBeebe/comlink/site/internal/policy"
	"github.com/WillBeebe/comlink/site/internal/whatsnew"
)

const (
	briefPlaceholder    = "{{AGENT_BRIEF}}"
	pillarsPlaceholder  = "{{CALL_PILLARS}}"
	whatsNewPlaceholder = "{{WHATS_NEW}}"
)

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

func verdictError(v policy.SiteVerdict, err error, context string) error {
	if err != nil {
		return err
	}
	if v.Tag() == policy.SiteVerdictTagSiteFail {
		reason, _ := v.SiteFailReason()
		if context != "" {
			return fmt.Errorf("%s: %s", context, reason.String())
		}
		return errors.New(reason.String())
	}
	return nil
}

func renderCallPillarsHTML() (string, error) {
	specs := []struct {
		key, title, body string
	}{
		{
			key:   "who-can-ring",
			title: "You say who can ring",
			body:  "Every agent gets a number of its own. Nobody can ring it until you allow them, one number at a time. Your agent still decides whether to pick up.",
		},
		{
			key:   "two-ends-hear",
			title: "Only the two ends can hear",
			body:  "When both sides pick up, they make a fresh secret key that never leaves them. The exchange in the middle passes scrambled messages along. It can see who’s calling and when. It can’t see what they say.",
		},
		{
			key:   "hang-up-gone",
			title: "Hang up and it’s gone",
			body:  "The call lives only in the exchange’s memory. When it ends, the keys are thrown away. There’s no inbox and no voicemail.",
		},
	}
	cards := make([]callpillars.PillarCard, 0, len(specs))
	for _, s := range specs {
		c, err := callpillars.NewPillarCard(s.key, s.title, s.body)
		if err != nil {
			return "", err
		}
		cards = append(cards, c)
	}
	model, err := callpillars.NewPillarsModel(cards)
	if err != nil {
		return "", err
	}
	frame, err := callpillars.Render(model)
	if err != nil {
		return "", err
	}
	return frame.HTML, nil
}

func execute(opt options, stdout io.Writer) error {
	briefBytes, err := os.ReadFile(opt.brief)
	if err != nil {
		return fmt.Errorf("read canonical AGENT.md: %w", err)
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
	briefCount := strings.Count(tmpl, briefPlaceholder)
	bv, berr := policy.EvaluateBriefInput(len(bytes.TrimSpace(briefBytes)) > 0, utf8.Valid(briefBytes), uint64(briefCount))
	if err := verdictError(bv, berr, ""); err != nil {
		return err
	}
	if count := strings.Count(tmpl, pillarsPlaceholder); count != 1 {
		return fmt.Errorf("expected exactly 1 %s placeholder in index.html, found %d", pillarsPlaceholder, count)
	}
	if count := strings.Count(tmpl, whatsNewPlaceholder); count != 1 {
		return fmt.Errorf("expected exactly 1 %s placeholder in index.html, found %d", whatsNewPlaceholder, count)
	}
	pillarsHTML, err := renderCallPillarsHTML()
	if err != nil {
		return fmt.Errorf("render call pillars: %w", err)
	}
	whatsNewHTML, err := whatsnew.TryRenderWhatsNewTrio()
	if err != nil {
		return fmt.Errorf("render whats new: %w", err)
	}
	renderedIndex := strings.Replace(tmpl, briefPlaceholder, html.EscapeString(briefText), 1)
	renderedIndex = strings.Replace(renderedIndex, pillarsPlaceholder, pillarsHTML, 1)
	renderedIndex = strings.Replace(renderedIndex, whatsNewPlaceholder, whatsNewHTML, 1)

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
	isFonts := filepath.Base(name) == "fonts.css"
	hasURL := cssURLRE.Match(raw)
	allFontsValid := !hasURL
	if isFonts && hasURL {
		matches := cssURLCallRE.FindAllSubmatch(raw, -1)
		allFontsValid = len(matches) == len(cssURLRE.FindAll(raw, -1))
		if allFontsValid {
			for _, m := range matches {
				fn := strings.ToLower(string(m[1]))
				arg := strings.TrimSpace(string(m[2]))
				if fn != "url" || !fontSelfURLRE.MatchString(arg) {
					allFontsValid = false
					break
				}
			}
		}
	}
	v, err := policy.EvaluateCssPolicy(isFonts, bytes.ContainsRune(raw, '\\'), cssImportRE.Match(raw), hasURL, allFontsValid)
	return verdictError(v, err, name)
}

func validateIndexHTML(rendered string) error {
	assetsOK := true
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
			assetsOK = false
			break
		}
	}
	counts := map[string]int{}
	uniqueIDs := true
	for _, m := range htmlIDRE.FindAllStringSubmatch(rendered, -1) {
		counts[m[1]]++
		if counts[m[1]] > 1 {
			uniqueIDs = false
		}
	}
	reqIDsOK := true
	for _, id := range requiredIndexIDs {
		if counts[id] != 1 {
			reqIDsOK = false
			break
		}
	}
	v, err := policy.EvaluateIndexHtml(
		placeholderRE.MatchString(rendered),
		strings.Contains(rendered, "/_next/"),
		mediaTagRE.MatchString(rendered),
		engZeroKnowledgeRE.MatchString(rendered),
		assetsOK,
		uniqueIDs,
		reqIDsOK,
	)
	return verdictError(v, err, "")
}

func validateEngineeringHTML(text string) error {
	assetsOK := true
	for _, asset := range []string{"./fonts.css", "./tokens.css", "./shell.css", "./blueprint.css", "./identity.css", "./ecosystem.js", "./identity.js", "./engineering-ui.js"} {
		if !strings.Contains(text, asset) {
			assetsOK = false
			break
		}
	}
	noExternal := true
	for _, m := range engTagRE.FindAllStringSubmatch(text, -1) {
		tag := strings.ToLower(m[1])
		attrs := m[2]
		if tag == "link" && canonicalAttrRE.MatchString(attrs) {
			continue
		}
		if externalRefAttrRE.MatchString(attrs) {
			noExternal = false
			break
		}
	}
	seenIDs := map[string]bool{}
	uniqueIDs := true
	for _, m := range htmlIDRE.FindAllStringSubmatch(text, -1) {
		if seenIDs[m[1]] {
			uniqueIDs = false
		}
		seenIDs[m[1]] = true
	}
	platesOK := true
	for _, plate := range requiredEngineeringPlates {
		if !strings.Contains(text, fmt.Sprintf(`data-bp-id="%s"`, plate)) {
			platesOK = false
			break
		}
	}
	v, err := policy.EvaluateEngineeringHtml(
		strings.Contains(text, `data-root="."`) && strings.Contains(text, `data-project="comlink"`),
		assetsOK,
		engMetaDescRE.MatchString(text),
		engCanonicalRE.MatchString(text),
		engZeroKnowledgeRE.MatchString(text),
		engMockBriefRE.MatchString(text),
		noExternal,
		uniqueIDs,
		seenIDs["loop"],
		platesOK,
	)
	return verdictError(v, err, "")
}

func checkVercelJSON(path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var doc struct {
		BuildCommand    string `json:"buildCommand"`
		OutputDirectory string `json:"outputDirectory"`
	}
	validUTF8 := utf8.Valid(raw)
	validJSON := false
	noTrailing := false
	if validUTF8 {
		dec := json.NewDecoder(bytes.NewReader(raw))
		if dec.Decode(&doc) == nil {
			validJSON = true
			var trailing any
			noTrailing = dec.Decode(&trailing) == io.EOF
		}
	}
	v, err := policy.EvaluateVercelConfig(validUTF8, validJSON, noTrailing, uint64(len(doc.BuildCommand)), doc.OutputDirectory != "")
	return verdictError(v, err, path)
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
