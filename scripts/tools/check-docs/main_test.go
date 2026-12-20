package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckDocsSyntheticRepo(t *testing.T) {
	dir := t.TempDir()
	mustWrite := func(rel, content string) {
		t.Helper()
		full := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	mustWrite("cmd/comlink/main.go", "package main\n")
	mustWrite("exchange/mix.exs", "# mix\n")
	mustWrite("docs/ARCHITECTURE.md", "Binaries: comlink and comlink_switch.\nSee [README](../README.md) and [web](https://example.com).\n")
	mustWrite("README.md", "See [architecture](docs/ARCHITECTURE.md#top).\n")
	mustWrite("third_party/ignored.md", "Broken [link](does-not-exist.md) and /private/tmp/ok\n")

	var out bytes.Buffer
	code, err := run(dir, true, &out)
	if err != nil || code != 0 {
		t.Fatalf("expected clean pass, code=%d err=%v out=%s", code, err, out.String())
	}
	if !strings.Contains(out.String(), "Checked 2 markdown files; issues=0") {
		t.Fatalf("unexpected output: %s", out.String())
	}

	// Introduce broken link, scratch path, and undocumented binary.
	mustWrite("cmd/comlink-extra/main.go", "package main\n")
	mustWrite("README.md", "Bad [missing](nope.md) and file:///tmp/x\n")

	out.Reset()
	code, err = run(dir, true, &out)
	if err != nil || code != 1 {
		t.Fatalf("expected strict failure, code=%d err=%v out=%s", code, err, out.String())
	}
	text := out.String()
	for _, want := range []string{"broken link: README.md:1 -> nope.md", "non-portable path: README.md:1", "undocumented binary in docs/ARCHITECTURE.md: comlink-extra"} {
		if !strings.Contains(text, want) {
			t.Fatalf("expected %q in output:\n%s", want, text)
		}
	}

	// Non-strict mode returns 0 even with issues.
	out.Reset()
	code, err = run(dir, false, &out)
	if err != nil || code != 0 {
		t.Fatalf("expected non-strict exit 0, code=%d err=%v", code, err)
	}
}
