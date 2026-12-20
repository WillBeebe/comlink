package main

import (
	"strings"
	"testing"
)

func TestValidateNexumSourceJSON(t *testing.T) {
	clean := []byte(`{"Module":{"Path":"github.com/WillBeebe/nexum/v3"},"Replace":null}`)
	if err := validateNexumSourceJSON(clean); err != nil {
		t.Fatalf("expected clean module accepted, got %v", err)
	}
	withReplace := []byte(`{"Module":{"Path":"github.com/WillBeebe/nexum/v3"},"Replace":[{"Old":{"Path":"x"}}]}`)
	if err := validateNexumSourceJSON(withReplace); err == nil {
		t.Fatalf("expected replace module rejected")
	}
	wrongPath := []byte(`{"Module":{"Path":"example.com/other"},"Replace":null}`)
	if err := validateNexumSourceJSON(wrongPath); err == nil {
		t.Fatalf("expected wrong path rejected")
	}
}

func TestVerifyReportOutput(t *testing.T) {
	if err := verifyReportOutput("work-bounty", []byte(`{"example":"work-bounty","status":"accepted"}`+"\n")); err != nil {
		t.Fatalf("expected pass for accepted work-bounty, got %v", err)
	}
	if err := verifyReportOutput("work-bounty", []byte(`{"example":"work-bounty","status":"pending"}`)); err == nil || !strings.Contains(err.Error(), "not accepted") {
		t.Fatalf("expected rejection for unaccepted work-bounty, got %v", err)
	}
	if err := verifyReportOutput("delegation", []byte(`{"example":"delegation","status":"settled"}`)); err != nil {
		t.Fatalf("expected pass for delegation, got %v", err)
	}
	if err := verifyReportOutput("delegation", []byte(`{"example":"wrong","status":"settled"}`)); err == nil || !strings.Contains(err.Error(), "wrong result identity") {
		t.Fatalf("expected wrong identity error, got %v", err)
	}
}
