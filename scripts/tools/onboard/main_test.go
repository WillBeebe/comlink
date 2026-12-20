package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSelectStateDirAndReceiverConfig(t *testing.T) {
	home := t.TempDir()
	got, err := selectStateDir(home, "codex", "")
	if err != nil || got != filepath.Join(home, ".local", "share", "comlink") {
		t.Fatalf("expected default state, got %q err=%v", got, err)
	}

	legacy := filepath.Join(home, ".local", "share", "comlink-codex")
	if err := os.MkdirAll(legacy, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(legacy, "handset.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err = selectStateDir(home, "codex", "")
	if err != nil || got != legacy {
		t.Fatalf("expected legacy state, got %q err=%v", got, err)
	}

	def := filepath.Join(home, ".local", "share", "comlink")
	if err := os.MkdirAll(def, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(def, "handset.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := selectStateDir(home, "codex", ""); err == nil || !strings.Contains(err.Error(), "Two existing identities") {
		t.Fatalf("expected ambiguity error, got %v", err)
	}

	if err := os.WriteFile(filepath.Join(def, "config.json"), []byte(`{"runtime":"codex","runtime_binary":"/bin/true","api_key_file":"/tmp/k","max_requests":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := detectReceiverConfig(def, "")
	if err != nil || cfg != filepath.Join(def, "config.json") {
		t.Fatalf("expected detected config, got %q err=%v", cfg, err)
	}
}

func TestLegacyProcessConflictAndLauncher(t *testing.T) {
	state := "/home/user/.local/share/comlink"
	psOut := "101 /usr/local/bin/comlink mcp --file " + state + "/handset.json\n"
	if err := checkLegacyProcessConflict(psOut, 999, state, "", false); err == nil {
		t.Fatalf("expected legacy conflict error")
	}
	if err := checkLegacyProcessConflict(psOut, 999, state, "", true); err != nil {
		t.Fatalf("expected no conflict when control.sock exists, got %v", err)
	}

	dir := t.TempDir()
	launcher := filepath.Join(dir, "comlink-connect")
	if err := writeOrVerifyLauncher(launcher, "/opt/venv/bin/python", state); err != nil {
		t.Fatalf("create launcher failed: %v", err)
	}
	if err := writeOrVerifyLauncher(launcher, "/opt/venv/bin/python", state); err != nil {
		t.Fatalf("verify identical launcher failed: %v", err)
	}
	if err := writeOrVerifyLauncher(launcher, "/opt/venv/bin/python", "/other/state"); err == nil {
		t.Fatalf("expected mismatch error for different setup")
	}
}

func TestParsePyprojectVersion(t *testing.T) {
	ver, err := parsePyprojectVersion("[project]\nname = \"comlink-adapter\"\nversion = \"0.1.0b7\"\n")
	if err != nil || ver != "0.1.0b7" {
		t.Fatalf("unexpected version %q err=%v", ver, err)
	}
}
