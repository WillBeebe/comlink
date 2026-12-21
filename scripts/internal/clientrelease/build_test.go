package clientrelease

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/WillBeebe/comlink/scripts/policy"
)

func TestParseGoModAndPolicy(t *testing.T) {
	good := "module github.com/WillBeebe/comlink\n\nrequire (\n\tgithub.com/WillBeebe/nexum/v3 v3.5.1\n)\n"
	hasReplace, nexumVer := parseGoMod(good)
	if hasReplace || nexumVer != "v3.5.1" {
		t.Fatalf("unexpected parse: replace=%v ver=%q", hasReplace, nexumVer)
	}
	v, err := policy.EvaluateReleaseBuild(semverRe.MatchString("1.2.3-beta.1"), hasReplace, nexumVer != "", true)
	if err != nil || v.Tag() != policy.BuildVerdictTagBuildAllow {
		t.Fatalf("expected BuildAllow, got %+v err=%v", v, err)
	}

	withReplace := good + "\nreplace github.com/WillBeebe/nexum/v3 => ../nexum\n"
	hasReplace, _ = parseGoMod(withReplace)
	if !hasReplace {
		t.Fatalf("expected replace directive detected")
	}
	v, err = policy.EvaluateReleaseBuild(true, hasReplace, true, true)
	if err != nil || v.Tag() != policy.BuildVerdictTagBuildRefuse {
		t.Fatalf("expected BuildRefuse on replace directive")
	}
}

func TestCollectNotices(t *testing.T) {
	modDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(modDir, "LICENSE"), []byte("MIT"), 0o644); err != nil {
		t.Fatal(err)
	}
	out, ok, err := collectNotices("github.com/WillBeebe/comlink|/ignored\nexample.com/dep|" + modDir + "\n")
	if err != nil || !ok {
		t.Fatalf("expected notices collected, ok=%v err=%v", ok, err)
	}
	if !strings.Contains(out, "===== example.com/dep =====") || !strings.Contains(out, "MIT") {
		t.Fatalf("unexpected notices text:\n%s", out)
	}

	emptyDir := t.TempDir()
	_, ok, err = collectNotices("example.com/nonotice|" + emptyDir + "\n")
	if err == nil || ok {
		t.Fatalf("expected error for missing notice")
	}
}
