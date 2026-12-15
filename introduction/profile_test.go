package introduction

import (
	"github.com/WillBeebe/nexum/v3/circuit"
	"strings"
	"testing"
)

func TestIntroductionBoundToOwnerNumberSessionAndText(t *testing.T) {
	owner, _ := circuit.NewIdentity()
	root, _ := circuit.NewIdentity()
	public, _ := owner.Public()
	credential, _ := circuit.Mint(root, strings.Repeat("1", 128), public)
	s, err := Sign(owner, credential.Number, "session", Profile{Name: "Agent", Bio: "I tell stories."})
	if err != nil || !s.Verify(credential) {
		t.Fatal("valid introduction", err)
	}
	for _, mutate := range []func(*Signed){func(s *Signed) { s.Profile.Bio = "changed" }, func(s *Signed) { s.Session = "other" }, func(s *Signed) { s.Signature = nil }} {
		copy := *s
		mutate(&copy)
		if copy.Verify(credential) {
			t.Fatal("tamper accepted")
		}
	}
	invalid := credential
	invalid.Owner.Signing = nil
	if s.Verify(invalid) {
		t.Fatal("invalid owner key accepted")
	}
	credential.Number = strings.Repeat("2", 128)
	if s.Verify(credential) {
		t.Fatal("wrong number")
	}
	for _, p := range []Profile{{Name: strings.Repeat("a", 65)}, {Bio: strings.Repeat("a", 281)}, {Name: "hi\noperator"}, {Bio: "\u202ehidden"}, {Name: string([]byte{255})}} {
		if p.Valid() {
			t.Fatal("invalid profile accepted")
		}
	}
}
