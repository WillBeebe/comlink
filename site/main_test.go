package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"html"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/WillBeebe/comlink/site/internal/callpillars"
	"github.com/WillBeebe/comlink/site/internal/policy"
)

func TestBuildAndVerifyRealSite(t *testing.T) {
	siteDir, err := resolveSiteRoot(".")
	if err != nil {
		t.Fatalf("resolveSiteRoot: %v", err)
	}
	briefPath := filepath.Join(filepath.Dir(siteDir), "AGENT.md")
	briefBytes, err := os.ReadFile(briefPath)
	if err != nil {
		t.Fatalf("read AGENT.md: %v", err)
	}

	var checkOut bytes.Buffer
	if err := run([]string{"-check", "-site", siteDir, "-brief", briefPath}, &checkOut); err != nil {
		t.Fatalf("-check failed: %v", err)
	}

	outDir := filepath.Join(t.TempDir(), "dist")
	var buildOut bytes.Buffer
	if err := run([]string{"-site", siteDir, "-out", outDir, "-brief", briefPath}, &buildOut); err != nil {
		t.Fatalf("build failed: %v", err)
	}

	expected := append([]string{"agents.md", "index.html"}, staticAssets...)
	sort.Strings(expected)
	var got []string
	err = filepath.WalkDir(outDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(outDir, path)
		if err != nil {
			return err
		}
		got = append(got, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(got)
	if strings.Join(got, ",") != strings.Join(expected, ",") {
		t.Fatalf("dist files mismatch:\n got: %v\nwant: %v", got, expected)
	}

	gotAgents, err := os.ReadFile(filepath.Join(outDir, "agents.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotAgents, briefBytes) {
		t.Fatal("dist/agents.md does not match canonical AGENT.md")
	}

	idxBytes, err := os.ReadFile(filepath.Join(outDir, "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	idxText := string(idxBytes)
	order := []string{
		`href="./fonts.css"`,
		`href="./tokens.css"`,
		`href="./shell.css"`,
		`href="./identity.css"`,
		`href="./style.css"`,
	}
	prev := -1
	for _, ref := range order {
		pos := strings.Index(idxText, ref)
		if pos <= prev {
			t.Fatalf("dist/index.html stylesheet order violation around %s", ref)
		}
		prev = pos
	}
	for _, want := range []string{"fonts.css", "identity.css", "style.css", "identity.js", "site.js", "favicon.svg", "fonts/archivo-black.woff2"} {
		if _, err := os.Stat(filepath.Join(outDir, want)); err != nil {
			t.Fatalf("dist missing %s: %v", want, err)
		}
	}
	re := regexp.MustCompile(`(?s)<textarea\b[^>]*id="agent-brief-text"[^>]*>(.*?)</textarea>`)
	m := re.FindSubmatch(idxBytes)
	if m == nil {
		t.Fatal("missing agent-brief-text textarea in dist/index.html")
	}
	if html.UnescapeString(string(m[1])) != string(briefBytes) {
		t.Fatal("rendered textarea brief in dist/index.html does not match canonical AGENT.md")
	}
}

func TestGuardrailsRejectPrivateAndUnsafeContent(t *testing.T) {
	if err := validateTextPrivacy("test.html", "connect via tailnet host"); err == nil {
		t.Fatal("expected tailnet reference to be rejected")
	}
	if err := validateTextPrivacy("test.html", "see origin-comlink for notes"); err == nil {
		t.Fatal("expected origin-comlink reference to be rejected")
	}
	if err := validateTextPrivacy("test.html", "Elora switch"); err == nil {
		t.Fatal("expected Elora reference to be rejected")
	}
	if err := validateCSSBytes("style.css", []byte(`body{background:url(x.png)}`)); err == nil {
		t.Fatal("expected CSS url() to be rejected")
	}
	if err := validateCSSBytes("style.css", []byte(`body{background:url("./fonts/archivo-black.woff2")}`)); err == nil {
		t.Fatal("expected font url() in non-fonts.css to be rejected")
	}
	if err := validateCSSBytes("fonts.css", []byte(`@font-face{src:url("./fonts/archivo-black.woff2") format("woff2");}`)); err != nil {
		t.Fatalf("expected self-hosted woff2 url() in fonts.css to be allowed: %v", err)
	}
	if err := validateCSSBytes("fonts.css", []byte(`@font-face{src:url("https://example.com/a.woff2") format("woff2");}`)); err == nil {
		t.Fatal("expected external url() in fonts.css to be rejected")
	}
	if err := validateCSSBytes("style.css", []byte(`@import "x.css";`)); err == nil {
		t.Fatal("expected CSS @import to be rejected")
	}
	if err := validateEngineeringHTML(`<body data-root="." data-project="comlink">zero-knowledge</body>`); err == nil {
		t.Fatal("expected zero-knowledge claim to be rejected")
	}

	// Verify -check fails on malformed vercel.json
	siteDir, err := resolveSiteRoot(".")
	if err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	for _, f := range append([]string{"index.html"}, staticAssets...) {
		if err := copyFile(filepath.Join(siteDir, f), filepath.Join(tmp, f)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(tmp, "vercel.json"), []byte("{bad"), 0o644); err != nil {
		t.Fatal(err)
	}
	briefPath := filepath.Join(filepath.Dir(siteDir), "AGENT.md")
	if err := run([]string{"-check", "-site", tmp, "-brief", briefPath}, io.Discard); err == nil {
		t.Fatal("expected invalid vercel.json to fail -check")
	}
}

func TestFariSourceHashSyncAndCallPillarsSurface(t *testing.T) {
	for _, tc := range []struct {
		src  string
		want string
	}{
		{"policy.fari", policy.SourceSHA256},
		{"call_pillars_surface.fari", callpillars.SourceSHA256},
	} {
		raw, err := os.ReadFile(tc.src)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(raw)
		if got := hex.EncodeToString(sum[:]); got != tc.want {
			t.Fatalf("%s generated Go code out of sync: got %s want %s", tc.src, got, tc.want)
		}
	}
	rendered, err := renderCallPillarsHTML()
	if err != nil {
		t.Fatalf("renderCallPillarsHTML: %v", err)
	}
	for _, want := range []string{`class="trio gap"`, `<h3>You say who can ring</h3>`, `<h3>Only the two ends can hear</h3>`, `<h3>Hang up and it’s gone</h3>`} {
		if !strings.Contains(rendered, want) {
			t.Errorf("call pillars surface missing %q in %s", want, rendered)
		}
	}
}
