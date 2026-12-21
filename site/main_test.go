package main

import (
	"bytes"
	"html"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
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
	entries, err := os.ReadDir(outDir)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range entries {
		got = append(got, e.Name())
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
	baseCSSPos := strings.Index(idxText, `href="/comlink.css"`)
	idCSSPos := strings.Index(idxText, `href="/identity.css"`)
	if baseCSSPos < 0 || idCSSPos <= baseCSSPos {
		t.Fatal("dist/index.html must load /identity.css after /comlink.css")
	}
	if !strings.Contains(idxText, `src="/identity.js"`) {
		t.Fatal("dist/index.html missing /identity.js")
	}
	for _, want := range []string{"identity.css", "identity.js", "favicon.svg"} {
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
