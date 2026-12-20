package main

import (
	"errors"
	"testing"

	"github.com/WillBeebe/comlink/examples/handset"
)

func TestValidateEndpoint(t *testing.T) {
	good := []string{
		"https://api.comlink.fyi/mcp",
		"http://127.0.0.1:8080/mcp",
		"http://[::1]:8080/mcp",
	}
	for _, u := range good {
		if err := validateEndpoint(u); err != nil {
			t.Fatalf("expected valid endpoint %q, got %v", u, err)
		}
	}

	bad := []string{
		"http://api.comlink.fyi/mcp",
		"https://api.comlink.fyi/wrong",
		"https://api.comlink.fyi/mcp?x=1",
		"https://api.comlink.fyi/mcp#frag",
		"https://user@api.comlink.fyi/mcp",
		"ftp://api.comlink.fyi/mcp",
	}
	for _, u := range bad {
		if err := validateEndpoint(u); err == nil {
			t.Fatalf("expected endpoint %q to be rejected", u)
		}
	}
}

func TestReverseASCIIAndExpectRefused(t *testing.T) {
	if got := reverseASCII("abcd1234"); got != "4321dcba" {
		t.Fatalf("unexpected reverse: %q", got)
	}
	if err := expectRefused(func() error { return handset.ErrRefused }); err != nil {
		t.Fatalf("expected ErrRefused accepted, got %v", err)
	}
	if err := expectRefused(func() error { return nil }); err == nil {
		t.Fatalf("expected error when refusal missing")
	}
	if err := expectRefused(func() error { return errors.New("other") }); err == nil {
		t.Fatalf("expected error for non-refusal error")
	}
}
