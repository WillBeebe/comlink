package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"testing"
)

func TestSourceSHA256MatchesFariSource(t *testing.T) {
	raw, err := os.ReadFile("policy.fari")
	if err != nil {
		t.Fatalf("read policy.fari: %v", err)
	}
	sum := sha256.Sum256(raw)
	if got := hex.EncodeToString(sum[:]); got != SourceSHA256 {
		t.Fatalf("policy_fari.go out of sync with policy.fari: got %s want %s", got, SourceSHA256)
	}
}

func TestEvaluateReleaseBuild(t *testing.T) {
	v, err := EvaluateReleaseBuild(true, false, true, true)
	if err != nil || v.Tag() != BuildVerdictTagBuildAllow {
		t.Fatalf("expected BuildAllow, got %+v err=%v", v, err)
	}
	cases := []struct {
		name                            string
		semver, replace, nexum, notices bool
		wantSubstring                   string
	}{
		{"bad semver", false, false, true, true, "semver"},
		{"has replace", true, true, true, true, "replace"},
		{"missing nexum", true, false, false, true, "nexum/v3"},
		{"missing notices", true, false, true, false, "notices"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := EvaluateReleaseBuild(tc.semver, tc.replace, tc.nexum, tc.notices)
			if err != nil {
				t.Fatalf("unexpected err: %v", err)
			}
			if got.Tag() != BuildVerdictTagBuildRefuse {
				t.Fatalf("expected refuse, got tag %v", got.Tag())
			}
			reason, ok := got.BuildRefuseReason()
			if !ok || reason.String() == "" {
				t.Fatalf("expected non-empty refuse reason")
			}
		})
	}
}

func TestInstallPolicies(t *testing.T) {
	for _, p := range []Platform{PlatformLinuxAmd64, PlatformLinuxArm64, PlatformDarwinAmd64, PlatformDarwinArm64} {
		ok, err := PlatformSupported(p)
		if err != nil || !ok {
			t.Fatalf("expected platform %v supported, got %v err=%v", p, ok, err)
		}
	}
	if ok, err := PlatformSupported(PlatformUnsupportedPlatform); err != nil || ok {
		t.Fatalf("expected unsupported platform false, got %v err=%v", ok, err)
	}

	pre, err := EvaluateInstallPrecheck(false, true, true, true, true)
	if err != nil || pre.Tag() != InstallVerdictTagInstallAllow {
		t.Fatalf("expected InstallAllow, got %+v err=%v", pre, err)
	}
	if pre, err := EvaluateInstallPrecheck(true, true, true, true, true); err != nil || pre.Tag() != InstallVerdictTagInstallRefuse {
		t.Fatalf("expected root refused, got %+v err=%v", pre, err)
	}

	// Fresh install
	act, err := EvaluateExistingTarget(false, false, true, false, false, false)
	if err != nil || act.Tag() != TargetActionTagTargetInstallFresh {
		t.Fatalf("expected TargetInstallFresh, got %+v err=%v", act, err)
	}
	// Symlink refused
	act, err = EvaluateExistingTarget(true, true, true, true, true, true)
	if err != nil || act.Tag() != TargetActionTagTargetRefuse {
		t.Fatalf("expected symlink refused, got %+v err=%v", act, err)
	}
	// Identical digest reused
	act, err = EvaluateExistingTarget(true, false, true, true, true, false)
	if err != nil || act.Tag() != TargetActionTagTargetReuseExisting {
		t.Fatalf("expected TargetReuseExisting, got %+v err=%v", act, err)
	}
	// Different digest upgraded when --upgrade set
	act, err = EvaluateExistingTarget(true, false, true, false, true, true)
	if err != nil || act.Tag() != TargetActionTagTargetUpgradeExisting {
		t.Fatalf("expected TargetUpgradeExisting, got %+v err=%v", act, err)
	}
	// Different digest refused without --upgrade
	act, err = EvaluateExistingTarget(true, false, true, false, true, false)
	if err != nil || act.Tag() != TargetActionTagTargetRefuse {
		t.Fatalf("expected refuse without --upgrade, got %+v err=%v", act, err)
	}

	mv, err := EvaluateReleaseManifest(true, true, true, true, true, true)
	if err != nil || mv.Tag() != ManifestVerdictTagManifestValid {
		t.Fatalf("expected ManifestValid, got %+v err=%v", mv, err)
	}
	mv, err = EvaluateReleaseManifest(true, true, true, true, false, true)
	if err != nil || mv.Tag() != ManifestVerdictTagManifestRefuse {
		t.Fatalf("expected ManifestRefuse for bad event_version, got %+v err=%v", mv, err)
	}
}

func TestOnboardDocsAndScalePolicies(t *testing.T) {
	if ok, err := HostSupported(OnboardHostHostOpenCode); err != nil || !ok {
		t.Fatalf("expected HostOpenCode supported")
	}
	if ok, err := HostSupported(OnboardHostHostUnknown); err != nil || ok {
		t.Fatalf("expected HostUnknown unsupported")
	}

	if c, err := EvaluateIdentitySelection(false, true, true); err != nil || c != IdentityChoiceRefuseAmbiguousIdentity {
		t.Fatalf("expected ambiguous identity refusal, got %v err=%v", c, err)
	}
	if c, err := EvaluateIdentitySelection(false, false, true); err != nil || c != IdentityChoiceUseLegacyState {
		t.Fatalf("expected legacy state selection, got %v err=%v", c, err)
	}
	if p, err := EvaluateProcessConflict(true, true, false); err != nil || p != ProcessVerdictProcessLegacyActive {
		t.Fatalf("expected legacy active conflict, got %v err=%v", p, err)
	}
	if a, err := EvaluateAdapterUpgrade(false, true); err != nil || a != AdapterActionAdapterRefuseRunning {
		t.Fatalf("expected refuse while running, got %v err=%v", a, err)
	}

	if d, err := EvaluateDocLink(DocLinkKindLinkLocalMissingInRepo); err != nil || d != DocLinkVerdictDocLinkBroken {
		t.Fatalf("expected broken doc link, got %v err=%v", d, err)
	}
	if g, err := EvaluateDocsGate(true, true); err != nil || g != GateVerdictGateFail {
		t.Fatalf("expected strict gate fail, got %v err=%v", g, err)
	}
	if g, err := EvaluateDocsGate(false, true); err != nil || g != GateVerdictGatePass {
		t.Fatalf("expected non-strict gate pass, got %v err=%v", g, err)
	}

	if r, err := EvaluateRampSample(true, false); err != nil || r != RampStopRampStopMemory {
		t.Fatalf("expected memory stop, got %v err=%v", r, err)
	}
	if r, err := EvaluateRampSample(false, true); err != nil || r != RampStopRampStopDeadline {
		t.Fatalf("expected deadline stop, got %v err=%v", r, err)
	}
	if n, err := EvaluateRampStep(true, false, true); err != nil || n != RampNextRampHaltLatency {
		t.Fatalf("expected latency halt, got %v err=%v", n, err)
	}
}
