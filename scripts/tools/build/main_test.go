package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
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
