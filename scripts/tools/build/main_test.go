package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/WillBeebe/comlink/scripts/internal/clientrelease"
)

func TestBuildReleaseRefusesBadSemverBeforeCreatingOutDir(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module github.com/WillBeebe/comlink\nrequire github.com/WillBeebe/nexum/v3 v3.5.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(t.TempDir(), "candidate")
	err := buildRelease(root, "v1.0.0-invalid", outDir)
	if err == nil || !strings.Contains(err.Error(), "semver") {
		t.Fatalf("expected semver error, got %v", err)
	}
	if _, statErr := os.Stat(outDir); !os.IsNotExist(statErr) {
		t.Fatalf("output dir should not have been created on policy refusal")
	}
}

func writeFakeComlinkModule(t *testing.T, mainBody string) string {
	t.Helper()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module example.com/fakecomlink\n\ngo 1.24.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cmdDir := filepath.Join(root, "cmd", "comlink")
	if err := os.MkdirAll(cmdDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cmdDir, "main.go"), []byte(mainBody), 0o644); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestBuildTargetsParallelAndDeterministic(t *testing.T) {
	root := writeFakeComlinkModule(t, "package main\n\nvar version = \"dev\"\n\nfunc main() { println(version) }\n")

	out1 := t.TempDir()
	meta1 := clientrelease.Metadata{Version: "1.9.0", Artifacts: map[string]string{}}
	if err := meta1.BuildTargets(root, out1, clientrelease.ReleaseTargets); err != nil {
		t.Fatalf("first parallel BuildTargets failed: %v", err)
	}

	out2 := t.TempDir()
	meta2 := clientrelease.Metadata{Version: "1.9.0", Artifacts: map[string]string{}}
	if err := meta2.BuildTargets(root, out2, clientrelease.ReleaseTargets); err != nil {
		t.Fatalf("second parallel BuildTargets failed: %v", err)
	}

	if len(meta1.Artifacts) != len(clientrelease.ReleaseTargets) {
		t.Fatalf("expected %d artifacts, got %d (%v)", len(clientrelease.ReleaseTargets), len(meta1.Artifacts), meta1.Artifacts)
	}
	for _, tgt := range clientrelease.ReleaseTargets {
		name := fmt.Sprintf("comlink-%s-%s", tgt.GOOS, tgt.GOARCH)
		got1, err := clientrelease.SHA256File(filepath.Join(out1, name))
		if err != nil {
			t.Fatalf("missing output binary %s: %v", name, err)
		}
		if meta1.Artifacts[name] != got1 {
			t.Fatalf("metadata digest mismatch for %s: meta=%s disk=%s", name, meta1.Artifacts[name], got1)
		}
		if meta1.Artifacts[name] != meta2.Artifacts[name] {
			t.Fatalf("non-deterministic build for %s: run1=%s run2=%s", name, meta1.Artifacts[name], meta2.Artifacts[name])
		}
	}

	b1, err := json.MarshalIndent(meta1, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	b2, err := json.MarshalIndent(meta2, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b1, b2) {
		t.Fatalf("release.json output is not deterministic:\nrun1:\n%s\nrun2:\n%s", b1, b2)
	}
}

func TestBuildTargetsReportsBuildErrorWithoutPartialArtifacts(t *testing.T) {
	root := writeFakeComlinkModule(t, "package main\n\nfunc main() { undefinedSymbol() }\n")
	meta := clientrelease.Metadata{Version: "1.9.0", Artifacts: map[string]string{}}
	err := meta.BuildTargets(root, t.TempDir(), clientrelease.ReleaseTargets)
	if err == nil {
		t.Fatalf("expected compile error from broken fake module")
	}
	if len(meta.Artifacts) != 0 {
		t.Fatalf("expected zero recorded artifacts on failure, got %v", meta.Artifacts)
	}
}

func TestHashFilesParallelDeterministic(t *testing.T) {
	dir := t.TempDir()
	names := []string{"a.bin", "b.bin", "c.bin", "d.bin"}
	for _, name := range names {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("payload-"+name), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	digests, err := hashFilesParallel(dir, names)
	if err != nil {
		t.Fatalf("hashFilesParallel failed: %v", err)
	}
	if len(digests) != len(names) {
		t.Fatalf("expected %d digests, got %d", len(names), len(digests))
	}
	for i, name := range names {
		want, err := clientrelease.SHA256File(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if digests[i] != want {
			t.Fatalf("digest[%d] (%s) = %s, want %s", i, name, digests[i], want)
		}
	}
	if _, err := hashFilesParallel(dir, []string{"a.bin", "missing.bin"}); err == nil {
		t.Fatalf("expected error for missing file")
	}
}
