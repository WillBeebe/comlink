package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/WillBeebe/comlink/adapter"
	"github.com/WillBeebe/comlink/handset"
)

func TestConnectHelp(t *testing.T) {
	t.Setenv("HOME", "")
	for _, arg := range []string{"-h", "--help"} {
		if err := run([]string{"connect", arg}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestConnectSetupLocalApprovalAndLimits(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	state, key, config := filepath.Join(base, "state"), filepath.Join(base, "test-key"), filepath.Join(base, "receiver.json")
	if err := os.WriteFile(key, []byte("dummy-local-only"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := map[string]any{"runtime": "ada", "api_key_file": key, "base_url": "https://example.invalid/v1", "model": "inert", "max_requests": 2}
	setup := []string{"connect", "setup", "--state", state, "--receiver-config", config}
	if err := run([]string{"connect", "setup", "--state", state}); err == nil {
		t.Fatal("missing opt-in accepted")
	}
	for k, v := range map[string]any{"max_requests": 101, "max_tokens": 4097, "turn_seconds": 121, "base_url": "", "api_key_file": ""} {
		old := cfg[k]
		cfg[k] = v
		if err := adapter.WritePrivate(config, cfg); err != nil {
			t.Fatal(err)
		}
		if err := run(setup); err == nil {
			t.Errorf("accepted invalid %s", k)
		}
		if old == nil {
			delete(cfg, k)
		} else {
			cfg[k] = old
		}
	}
	if err := adapter.WritePrivate(config, cfg); err != nil {
		t.Fatal(err)
	}
	if err := run(setup); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"handset.json", "control.sock", "handset.json.contacts.json"} {
		if _, err := os.Lstat(filepath.Join(state, f)); !os.IsNotExist(err) {
			t.Fatalf("unexpected enrollment: %s", f)
		}
	}
	if err := run(append(setup, "--approve-test")); err != nil {
		t.Fatal(err)
	}
	book := handset.AddressBook{Path: filepath.Join(state, "handset.json.contacts.json")}
	contacts, err := book.Access(nil)
	if err != nil || len(contacts) != 1 || !contacts[0].CommunicationApproved {
		t.Fatal("missing approved test contact")
	}
	ledger := filepath.Join(state, "receiver-budget.json")
	if err := adapter.WritePrivate(ledger, map[string]int{"limit": 2, "used": 1}); err != nil {
		t.Fatal(err)
	}
	cfg["max_requests"] = 3
	if err := adapter.WritePrivate(config, cfg); err != nil {
		t.Fatal(err)
	}
	if err := run(setup); err == nil {
		t.Fatal("new allocation silently accepted")
	}
	if err := run([]string{"connect", "receiver", "--state", state}); err == nil || !strings.Contains(err.Error(), "ledger") {
		t.Fatalf("unexpected receiver result: %v", err)
	}
	if spent, err := adapter.ReadPrivate(ledger); err != nil || spent["used"] != float64(1) {
		t.Fatal("changed spent ledger")
	}
}

func TestConnectRejectsIncompleteOwnerInstructions(t *testing.T) {
	for _, args := range [][]string{
		{"connect", "status", "--state", "relative"},
		{"connect", "send", "--to", "Jane"},
		{"connect", "add-contact", "--name", "Jane", "--number", "123"},
		{"connect", "add-contact", "--name", "Jane", "--number", "123", "--approve", "--withdraw"},
		{"connect", "setup", "--approve-test", "--test-number", strings.Repeat("a", 128)},
	} {
		if err := run(args); err == nil {
			t.Fatalf("accepted unsupported arguments %v", args)
		}
	}
}
