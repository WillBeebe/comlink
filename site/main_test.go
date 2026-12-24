package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"html"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/WillBeebe/comlink/site/internal/callpillars"
	"github.com/WillBeebe/comlink/site/internal/policy"
	"github.com/WillBeebe/comlink/site/internal/whatsnew"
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
		{"whats_new_surface.fari", whatsnew.FariSourceDigest},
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

	wnHTML, err := whatsnew.TryRenderWhatsNewTrio()
	if err != nil {
		t.Fatalf("TryRenderWhatsNewTrio: %v", err)
	}
	for _, want := range []string{
		`<div class="trio gap">`,
		`<h3>Easier to install</h3>`,
		`<h3>Deals travel on the call</h3>`,
		`<a href="https://nexum.fyi/">Nexum 3.6</a>`,
		`<h3>It learns which route works</h3>`,
		`that’s been doing well`,
	} {
		if !strings.Contains(wnHTML, want) {
			t.Errorf("whats_new surface missing %q in %s", want, wnHTML)
		}
	}
	if !whatsnew.WhatsNewBoundariesOk() {
		t.Fatal("whatsnew.WhatsNewBoundariesOk() returned false")
	}
	for i := int64(0); i <= 4; i++ {
		if !whatsnew.WhatsNewCardEscapeOk(i) {
			t.Fatalf("whatsnew.WhatsNewCardEscapeOk(%d) returned false", i)
		}
	}

	// Verify embedded site_policy.fari SHA-256 sync in site.js and run GJS four-track parity check.
	fariRaw, err := os.ReadFile("site_policy.fari")
	if err != nil {
		t.Fatal(err)
	}
	fariSum := sha256.Sum256(fariRaw)
	wantHeader := "// Source SHA256: " + hex.EncodeToString(fariSum[:])
	siteJS, err := os.ReadFile("site.js")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(siteJS), "/* BEGIN faric app -experimental-app -profile js -global __comlinkSitePolicy site_policy.fari */") ||
		!strings.Contains(string(siteJS), wantHeader) ||
		!strings.Contains(string(siteJS), "/* END faric app */") {
		t.Fatalf("site.js embedded site_policy.fari block out of sync (want %s)", wantHeader)
	}
	if gjs, err := exec.LookPath("gjs"); err == nil {
		script := `
globalThis.window = globalThis;
globalThis.document = {
  getElementById: () => null,
  querySelector: () => null,
  querySelectorAll: () => [],
  readyState: "loading",
  addEventListener: () => {},
};
` + string(siteJS) + `
const P = globalThis.__comlinkSitePolicy;
function assert(c, m) { if (!c) throw new Error("FAIL: " + m); }
// Compare all 11 receipts x 3 loud slots x 3 cues against HEAD reference logic.
function headTiming(cue, d0, d1, l0, l1) {
  if (d0 === d1 || l0 === l1) return "abstain";
  const coincide = (d0 < d1) === (l0 > l1);
  if (cue === "together") return coincide ? "yes" : "no";
  if (cue === "apart") return coincide ? "no" : "yes";
  return "abstain";
}
function headFourTrack(receiptIdx, loudSlot, finalCue) {
  const QUIET = { slot1: [0, 256], slot0: [256, 0], equal: [128, 128] };
  const say = { yes: "Yes", no: "No", abstain: "Can\u2019t tell" };
  const answerFor = (cue) => headTiming(cue, 255, 0, QUIET[loudSlot][0], QUIET[loudSlot][1]);
  const soundWord = (i) => {
    const l = QUIET[loudSlot];
    return l[0] === l[1] ? "It\u2019s as loud as the other one." : l[i] > l[1 - i] ? "It\u2019s the loud one." : "It\u2019s the quiet one.";
  };
  const why = (cue) => {
    if (loudSlot === "equal") return "Both sounds are equally loud, so there\u2019s no telling which one goes with the bright frame.";
    return "The bright frame and the loud sound came " + (loudSlot === "slot1" ? "together" : "apart") + ", and the caption says \u201c" + cue + "\u201d.";
  };
  const EVENTS = [
    "The picture arrives. It\u2019s bright, and the video will be compared with it.",
    "The first video frame arrives. It\u2019s dark, so it isn\u2019t the one.",
    "The second video frame arrives. It\u2019s bright, like the picture.",
    "The first bit of sound arrives. ",
    "The second bit of sound arrives. "
  ];
  const gone = finalCue === "cancel" && receiptIdx >= 7;
  let v, out = { held: false, effect: "Nothing happens yet." };
  if (receiptIdx < 6) {
    out.verdict = "Nothing to say yet.";
    out.detail = EVENTS[receiptIdx - 1] + (receiptIdx === 4 ? soundWord(0) : receiptIdx === 5 ? soundWord(1) : "");
  } else if (gone) {
    out.verdict = "Called off.";
    out.effect = "No task is put on hold.";
    out.detail = "Somebody hung up before all four strands were finished, so there is no final answer.";
  } else if (receiptIdx === 6) {
    v = answerFor("apart");
    out.verdict = say[v] + ", so far.";
    out.detail = "A first caption arrives. " + why("apart") + " It\u2019s a draft, and it can still change.";
  } else if (receiptIdx < 11) {
    v = answerFor(finalCue);
    out.verdict = say[v] + ", so far.";
    out.detail = receiptIdx === 7
      ? (finalCue === "apart" ? "The caption stays as it was. " : "The caption changes its mind. ") + why(finalCue)
      : ["The sound is finished. No more can arrive. The other three could still change.",
         "The video is finished. Two strands to go.",
         "The picture is finished. Only the caption could still change."][receiptIdx - 8];
  } else {
    v = answerFor(finalCue);
    out.verdict = say[v] + ". Final.";
    out.held = v === "yes";
    out.effect = out.held ? "One task goes on hold, once." : "No task is put on hold.";
    out.detail = "The caption is finished, so nothing can change any more. " + why(finalCue);
  }
  return out;
}
for (let r = 1; r <= 11; r++) {
  for (const slot of ["slot1", "slot0", "equal"]) {
    for (const cue of ["together", "apart", "cancel"]) {
      const got = P.compute_four_track(BigInt(r), slot, cue);
      const want = headFourTrack(r, slot, cue);
      assert(got.verdict === want.verdict && got.effect === want.effect && got.detail === want.detail && got.held === want.held,
        "mismatch at r=" + r + " slot=" + slot + " cue=" + cue + ": got=" + JSON.stringify(got) + " want=" + JSON.stringify(want));
    }
  }
}
assert(P.comlink_site_boundaries_ok() === true, "boundaries");
assert(Number(P.clamp_step(BigInt(-1), BigInt(5))) === 0, "clamp low");
assert(Number(P.clamp_step(BigInt(5), BigInt(5))) === 4, "clamp cap+1");
`
		tmp := filepath.Join(t.TempDir(), "check.js")
		if err := os.WriteFile(tmp, []byte(script), 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command(gjs, tmp).CombinedOutput()
		if err != nil {
			t.Fatalf("gjs site.js four-track parity failed: %v\n%s", err, out)
		}
	}
}
