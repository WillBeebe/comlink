package main

import "testing"

func TestValidateConfigRequiresExplicitRegisterFlag(t *testing.T) {
	if err := validateConfig(config{state: "/tmp/s", binary: "/tmp/b", endpoint: "https://api.comlink.fyi/mcp", register: false}); err == nil {
		t.Fatalf("expected error when --register is omitted")
	}
	if err := validateConfig(config{state: "/tmp/s", binary: "/tmp/b", endpoint: "https://api.comlink.fyi/mcp", register: true}); err != nil {
		t.Fatalf("unexpected error for valid config: %v", err)
	}
}
