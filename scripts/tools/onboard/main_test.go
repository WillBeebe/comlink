package main

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/WillBeebe/comlink/adapter"
	"github.com/WillBeebe/comlink/internal/clientversion"
	"github.com/WillBeebe/comlink/scripts/internal/clientrelease"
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
	if err := writeOrVerifyLauncher(launcher, "/opt/native/bin/comlink", state); err != nil {
		t.Fatalf("create launcher failed: %v", err)
	}
	if err := writeOrVerifyLauncher(launcher, "/opt/native/bin/comlink", state); err != nil {
		t.Fatalf("verify identical launcher failed: %v", err)
	}
	if err := writeOrVerifyLauncher(launcher, "/opt/native/bin/comlink", "/other/state"); err == nil {
		t.Fatalf("expected mismatch error for different setup")
	}
}

func testHome(t *testing.T) (options, string) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("client installer explicitly refuses root")
	}
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(home, 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("CODEX_HOME", filepath.Join(home, ".codex"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("COMLINK_AUDIENCE", "")
	key, config := filepath.Join(home, "key"), filepath.Join(home, "receiver.json")
	if err := os.WriteFile(key, []byte("offline-test-only"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := adapter.WritePrivate(config, map[string]any{
		"runtime": "ada", "api_key_file": key, "base_url": "https://example.invalid/v1", "model": "test", "max_requests": 2,
	}); err != nil {
		t.Fatal(err)
	}
	return options{host: "generic", state: filepath.Join(home, "state"), config: config}, filepath.Join(home, ".local", "bin")
}

func stageStub(receiver bool) func(context.Context, options, string) error {
	return func(_ context.Context, _ options, stage string) error {
		dir := filepath.Join(stage, ".local", "bin")
		if err := os.MkdirAll(dir, 0700); err != nil {
			return err
		}
		info := clientversion.Current("1.5.1-beta.1")
		if !receiver {
			info.ManagedReceiver = 0
		}
		raw, _ := json.Marshal(info)
		body := "#!/bin/sh\nif [ \"$1\" = version ]; then echo '" + string(raw) + "'; fi\n"
		if err := os.WriteFile(filepath.Join(dir, clientrelease.NoticesName), []byte("notices"), 0600); err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(dir, "comlink"), []byte(body), 0700)
	}
}

func TestOnboardRequiresOptInAndCompatibleBinary(t *testing.T) {
	o, bin := testHome(t)
	unapproved := o
	unapproved.config = ""
	if err := runOnboard(t.Context(), unapproved, func(context.Context, options, string) error { t.Fatal("install before opt-in"); return nil }); err == nil {
		t.Fatal("missing receiver authorization accepted")
	}
	if err := runOnboard(t.Context(), o, stageStub(false)); err == nil || !strings.Contains(err.Error(), "compatible managed receiver") {
		t.Fatalf("unexpected result %v", err)
	}
	for _, path := range []string{filepath.Join(bin, "comlink"), filepath.Join(bin, "comlink-connect"), o.state} {
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("created %s", path)
		}
	}
}

func TestOnboardLocalOnlyPreservesBudget(t *testing.T) {
	o, bin := testHome(t)
	if err := runOnboard(t.Context(), o, stageStub(true)); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{filepath.Join(bin, "comlink"), filepath.Join(bin, "comlink-connect"), filepath.Join(o.state, "mcp-config.json")} {
		if _, err := os.Stat(path); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"handset.json", "handset.json.contacts.json", "control.sock"} {
		if fileExists(filepath.Join(o.state, name)) {
			t.Fatalf("unexpected enrollment or approval: %s", name)
		}
	}
	ledger := filepath.Join(o.state, "receiver-budget.json")
	if err := adapter.WritePrivate(ledger, map[string]int{"limit": 2, "used": 1}); err != nil {
		t.Fatal(err)
	}
	o.config = ""
	o.approveTest = true
	if err := runOnboard(t.Context(), o, stageStub(true)); err != nil {
		t.Fatal(err)
	}
	cfg, err := adapter.ManagedConfig(o.state)
	if err != nil || cfg.TestNumber == "" {
		t.Fatalf("approval not saved: %v", err)
	}
	b, err := adapter.ReadPrivate(ledger)
	if err != nil || b["used"] != float64(1) {
		t.Fatalf("budget reset: %v %v", b, err)
	}
	if err := os.Remove(ledger); err != nil {
		t.Fatal(err)
	}
	if err := runOnboard(t.Context(), o, stageStub(true)); err == nil || fileExists(ledger) {
		t.Fatal("reset missing ledger on rerun")
	}
}

func TestFailedHostMergeRollsBackUpgradeAndTestApproval(t *testing.T) {
	o, bin := testHome(t)
	o.host = "codex"
	o.approveTest = true
	binary := filepath.Join(bin, "comlink")
	profile := filepath.Join(o.state, "handset.json")
	config := filepath.Join(os.Getenv("CODEX_HOME"), "config.toml")
	files := map[string]string{binary: "prior binary", profile: "private profile", config: "[mcp_servers.comlink]\ncommand = \"existing\"\n", filepath.Join(bin, clientrelease.NoticesName): "prior notices"}
	for path, contents := range files {
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(contents), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := runOnboard(t.Context(), o, stageStub(true)); err == nil {
		t.Fatal("replacement without --upgrade")
	}
	o.upgrade = true
	if err := runOnboard(t.Context(), o, stageStub(true)); err == nil || !strings.Contains(err.Error(), "conflicts") {
		t.Fatalf("wanted host conflict: %v", err)
	}
	for path, want := range files {
		if raw, err := os.ReadFile(path); err != nil || string(raw) != want {
			t.Fatalf("rollback failed for %s: %v", path, err)
		}
	}
	for _, path := range []string{filepath.Join(bin, "comlink-connect"), filepath.Join(o.state, "receiver-budget.json"), filepath.Join(o.state, "managed-receiver.json"), filepath.Join(o.state, "handset.json.contacts.json")} {
		if fileExists(path) {
			t.Fatalf("failed setup left %s", path)
		}
	}
}

func TestReceiverLauncherAndServiceNoLiveStart(t *testing.T) {
	o, bin := testHome(t)
	if err := os.MkdirAll(bin, 0700); err != nil {
		t.Fatal(err)
	}
	binary, launcher := filepath.Join(bin, "comlink ' local"), filepath.Join(bin, "comlink-connect")
	if err := os.WriteFile(binary, []byte("#!/bin/sh\nprintf '%s\\n' \"$@\"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := writeOrVerifyLauncher(launcher, binary, o.state); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(launcher, "status").Output()
	if err != nil || string(out) != "connect\nstatus\n--state\n"+o.state+"\n" {
		t.Fatalf("launcher output %q: %v", out, err)
	}
	path, body, err := serviceConfig(o.state, launcher)
	if err != nil || !strings.Contains(body, "receiver") || !strings.Contains(body, o.state) || strings.Contains(body, o.config) {
		t.Fatalf("invalid service %s: %v", path, err)
	}
	stubErr := errors.New("fake service start failure")
	err = startService(t.Context(), o.state, func(_ context.Context, prog string, args ...string) error {
		if prog != "systemctl" && prog != "launchctl" {
			t.Errorf("unexpected service manager %s", prog)
		}
		return stubErr
	})
	if !errors.Is(err, stubErr) {
		t.Fatalf("ignored activation error: %v", err)
	}
}

func TestRollbackLeavesConcurrentEdits(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config")
	var changes fileChanges
	if err := changes.apply(func() error { return os.WriteFile(path, []byte("setup"), 0600) }, path); err != nil {
		t.Fatal(err)
	}
	replacement := filepath.Join(dir, "edited")
	if err := os.WriteFile(replacement, []byte("later user edit"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(replacement, path); err != nil {
		t.Fatal(err)
	}
	if err := changes.finish(false); err == nil {
		t.Fatal("concurrent edit not reported")
	}
	if raw, _ := os.ReadFile(path); string(raw) != "later user edit" {
		t.Fatal("discarded concurrent edit")
	}
}

func TestServiceStartupWaitsForLocalControl(t *testing.T) {
	testHome(t)
	base, err := filepath.EvalSymlinks("/tmp")
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp(base, "cs-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	r, err := adapter.NewReceiver(adapter.ReceiverConfig{State: dir}, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "control.sock")
	listener, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if err := os.Chmod(sock, 0600); err != nil {
		t.Fatal(err)
	}
	served := make(chan struct{})
	go func() {
		defer close(served)
		conn, err := listener.Accept()
		if err == nil {
			adapter.ServeUnixControlConn(t.Context(), r, conn)
		}
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	var commands []string
	err = startService(ctx, dir, func(_ context.Context, program string, args ...string) error {
		commands = append(commands, program+" "+strings.Join(args, " "))
		return nil
	})
	if err != nil || !strings.Contains(strings.Join(commands, " "), adapter.ServiceName(dir)) {
		t.Fatalf("service manager commands: %v %v", commands, err)
	}
	<-served
	if status, err := r.Status(); err != nil || status["ready"] != false {
		t.Fatalf("claimed network readiness from local control: %v", status)
	}
}
