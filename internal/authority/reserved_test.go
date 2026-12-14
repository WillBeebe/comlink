package authority

import (
	"context"
	"github.com/WillBeebe/comlink/internal/admission"
	"github.com/WillBeebe/nexum/v3/circuit"
	"math/big"
	"strings"
	"testing"
	"time"
)

func TestAgentPrimeCertificate(t *testing.T) {
	n, ok := new(big.Int).SetString(admission.AgentPrime, 10)
	if !ok || len(admission.AgentPrime) != 128 {
		t.Fatal("invalid number")
	}
	one := big.NewInt(1)
	nm1 := new(big.Int).Sub(n, one)
	f := new(big.Int).Lsh(one, 384)
	if new(big.Int).Mul(big.NewInt(253794183790), f).Cmp(nm1) != 0 || new(big.Int).Mul(f, f).Cmp(n) <= 0 {
		t.Fatal("factor certificate")
	}
	if new(big.Int).Exp(big.NewInt(3), nm1, n).Cmp(one) != 0 {
		t.Fatal("Fermat witness")
	}
	half := new(big.Int).Rsh(new(big.Int).Set(nm1), 1)
	residue := new(big.Int).Sub(new(big.Int).Exp(big.NewInt(3), half, n), one)
	if new(big.Int).GCD(nil, nil, residue, n).Cmp(one) != 0 {
		t.Fatal("Pocklington witness")
	}
}
func TestReservedNumbersOwnerProofRestartAndNoReassignment(t *testing.T) {
	a, cfg, dir := fixture(t)
	a.Close()
	cfg.ReservedNumbers = true
	a, err := Open(dir, cfg, false)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	owner, _ := circuit.NewIdentity()
	pub, _ := owner.Public()
	other, _ := circuit.NewIdentity()
	otherPub, _ := other.Public()
	for _, n := range []string{admission.AgentPrime, strings.Repeat("0", 128)} {
		if !admission.IsReserved(n) {
			t.Fatal("not protected")
		}
	}
	if err = a.Reserve(context.Background(), admission.AgentPrime, pub); err != nil {
		t.Fatal(err)
	}
	if err = a.Reserve(context.Background(), admission.AgentPrime, pub); err != nil {
		t.Fatal("idempotency", err)
	}
	if a.Reserve(context.Background(), admission.AgentPrime, otherPub) == nil {
		t.Fatal("reassigned prime")
	}
	if a.Reserve(context.Background(), strings.Repeat("0", 128), pub) == nil {
		t.Fatal("owner bound twice")
	}
	stranger, err := complete(t, a, other, "enroll", "", nil)
	if err != nil || admission.IsReserved(stranger.Credential.Number) {
		t.Fatal("ordinary allocation", err)
	}
	got, err := complete(t, a, owner, "enroll", "", nil)
	if err != nil || got.Credential.Number != admission.AgentPrime {
		t.Fatal("reserved enrollment", err)
	}
	if err = got.Credential.Admitted(a.Roots()); err != nil {
		t.Fatal("credential bypass", err)
	}
	if _, err = complete(t, a, owner, "revoke", got.SubscriberID, nil); err != nil {
		t.Fatal(err)
	}
	a.Close()
	a, err = Open(dir, cfg, false)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if a.Reserve(context.Background(), admission.AgentPrime, otherPub) == nil {
		t.Fatal("revoked reservation released")
	}
	if _, err = complete(t, a, owner, "access", got.SubscriberID, nil); err == nil {
		t.Fatal("revoked endpoint returned")
	}
	a.Close()
	cfg.ReservedNumbers = false
	if reopened, err := Open(dir, cfg, false); err == nil {
		reopened.Close()
		t.Fatal("silently dropped reserved roots")
	}
}
func TestOrdinaryAuthorityDoesNotClaimReservedPrefixes(t *testing.T) {
	a, _, _ := fixture(t)
	if len(a.Roots()) != 1 {
		t.Fatal("foreign prefixes claimed")
	}
	owner, _ := circuit.NewIdentity()
	pub, _ := owner.Public()
	if a.Reserve(context.Background(), admission.AgentPrime, pub) == nil {
		t.Fatal("unconfigured authority reserved number")
	}
}

func TestReservationFencesEarlierRandomEnrollmentChallenge(t *testing.T) {
	a, cfg, dir := fixture(t)
	a.Close()
	cfg.ReservedNumbers = true
	a, err := Open(dir, cfg, false)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	owner, _ := circuit.NewIdentity()
	pub, _ := owner.Public()
	request, err := admission.Request(owner, "enroll", "", a.Audience(), nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	challenge, err := a.Challenge(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if err = a.Reserve(context.Background(), admission.AgentPrime, pub); err != nil {
		t.Fatal(err)
	}
	proof, err := admission.Approve(owner, challenge, a.Audience(), a.Roots(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = a.Complete(context.Background(), proof); err == nil {
		t.Fatal("stale random allocation displaced reservation")
	}
	enrolled, err := complete(t, a, owner, "enroll", "", nil)
	if err != nil || enrolled.Credential.Number != admission.AgentPrime {
		t.Fatal("reservation recovery", err)
	}
}
