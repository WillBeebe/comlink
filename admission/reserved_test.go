package admission_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/WillBeebe/comlink/admission"
)

func TestReservedNumbers(t *testing.T) {
	got := admission.ReservedNumbers()
	if len(got) != 11 {
		t.Fatalf("len(ReservedNumbers()) = %d, want 11", len(got))
	}
	if got[0] != admission.AgentPrime {
		t.Fatalf("ReservedNumbers()[0] = %q, want AgentPrime", got[0])
	}
	for i := 0; i <= 9; i++ {
		want := strings.Repeat(string(rune('0'+i)), 128)
		if got[i+1] != want {
			t.Fatalf("ReservedNumbers()[%d] = %q, want %q", i+1, got[i+1], want)
		}
	}
	for i, num := range got {
		if len(num) != 128 {
			t.Fatalf("ReservedNumbers()[%d] length = %d, want 128", i, len(num))
		}
		if !admission.ValidNumber(num) {
			t.Fatalf("ReservedNumbers()[%d] = %q is not a valid number", i, num)
		}
	}

	// Mutating the returned slice must not affect subsequent calls.
	snapshot := slices.Clone(got)
	got[0] = "mutated"
	again := admission.ReservedNumbers()
	if !slices.Equal(again, snapshot) {
		t.Fatalf("ReservedNumbers() mutated across calls: got %v, want %v", again, snapshot)
	}
	if !admission.IsReserved(admission.AgentPrime) {
		t.Fatal("IsReserved(AgentPrime) became false after slice mutation")
	}
}

func TestIsReserved(t *testing.T) {
	for _, num := range admission.ReservedNumbers() {
		if !admission.IsReserved(num) {
			t.Fatalf("IsReserved(%q) = false, want true", num)
		}
	}

	altPrime := "2" + admission.AgentPrime[1:]
	cases := []struct {
		name   string
		number string
		want   bool
	}{
		{name: "agent_prime", number: admission.AgentPrime, want: true},
		{name: "all_zeros", number: strings.Repeat("0", 128), want: true},
		{name: "all_nines", number: strings.Repeat("9", 128), want: true},
		{name: "empty", number: "", want: false},
		{name: "ordinary_valid_number", number: "comlink1" + strings.Repeat("0", 120), want: false},
		{name: "all_lowercase_a", number: strings.Repeat("a", 128), want: false},
		{name: "short_zeros", number: strings.Repeat("0", 127), want: false},
		{name: "long_zeros", number: strings.Repeat("0", 129), want: false},
		{name: "short_agent_prime", number: admission.AgentPrime[:127], want: false},
		{name: "long_agent_prime", number: admission.AgentPrime + "0", want: false},
		{name: "hyphenated_agent_prime", number: admission.AgentPrime[:64] + "-" + admission.AgentPrime[64:], want: false},
		{name: "mutated_agent_prime", number: altPrime, want: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := admission.IsReserved(tc.number); got != tc.want {
				t.Fatalf("IsReserved(%q) = %v, want %v", tc.number, got, tc.want)
			}
		})
	}
}
