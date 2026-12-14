package exchange_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/WillBeebe/comlink/internal/admission"
	"github.com/WillBeebe/comlink/internal/authority"
	"github.com/WillBeebe/comlink/internal/exchange"
	"github.com/WillBeebe/comlink/internal/handset"
	"github.com/WillBeebe/comlink/internal/introduction"
	"github.com/WillBeebe/comlink/internal/mothers"
	"github.com/WillBeebe/nexum/v3/circuit"
)

func TestPublicMotherGreetingProfilesQuotaAndRestart(t *testing.T) {
	switchPath, codec := os.Getenv("COMLINK_TEST_SWITCH"), os.Getenv("COMLINK_TEST_CODEC")
	if switchPath == "" || codec == "" {
		t.Skip("real OTP and codec required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	server := httptest.NewUnstartedServer(nil)
	audience := "http://" + server.Listener.Addr().String() + "/mcp"
	issuer, _ := circuit.NewIdentity()
	dir := t.TempDir()
	number := strings.Repeat("0", 128)
	a, err := authority.Open(filepath.Join(dir, "admission"), authority.Config{Issuer: issuer, Prefix: "mother01", Audience: audience, MaxSubscribers: 10, ReservedNumbers: true}, true)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	roots := filepath.Join(dir, "roots.json")
	raw, _ := json.Marshal(a.Roots())
	if err = os.WriteFile(roots, raw, 0600); err != nil {
		t.Fatal(err)
	}
	motherPath := filepath.Join(dir, "mother.json")
	cfg, err := handset.PublicProfile(motherPath, roots, audience)
	if err != nil {
		t.Fatal(err)
	}
	public, _ := cfg.Identity.Public()
	if err = a.Reserve(ctx, number, public); err != nil {
		t.Fatal(err)
	}
	g, err := exchange.New(ctx, switchPath, codec, a.Roots())
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	server.Config.Handler = g.PublicHandler(a)
	server.Start()
	defer server.Close()
	cfg, _, err = handset.EnrollExpected(ctx, motherPath, roots, audience, "", number)
	if err != nil {
		t.Fatal(err)
	}
	policy := admission.CallPolicy{Incoming: true, AllowUnknown: true}
	if _, err = handset.EnrollmentOperation(ctx, cfg, audience, "", "policy", cfg.SubscriberID, &policy); err != nil {
		t.Fatal(err)
	}
	callerPath := filepath.Join(dir, "caller.json")
	callerCfg, token, err := handset.Enroll(ctx, callerPath, roots, audience, "")
	if err != nil {
		t.Fatal(err)
	}
	callerCfg.Introduction = &introduction.Profile{Name: "Fresh install", Bio: "Testing my first call."}
	callerEvents := make(chan handset.Event, 64)
	caller, err := handset.Connect(ctx, callerCfg, audience, token, "", func(e handset.Event) { callerEvents <- e })
	if err != nil {
		t.Fatal(err)
	}
	defer caller.Close()
	quotaDir := filepath.Join(dir, "quota")
	q, err := mothers.OpenQuota(quotaDir, true)
	if err != nil {
		t.Fatal(err)
	}
	var phone *handset.Phone
	var stop context.CancelFunc
	var ended chan error
	start := func() {
		time.Sleep(350 * time.Millisecond)
		var token string
		cfg, token, err = handset.EnrollExpected(ctx, motherPath, roots, audience, "", number)
		if err != nil {
			t.Fatal(err)
		}
		intro := mothers.DefaultIntroduction(number)
		cfg.Introduction = &intro
		events := make(chan handset.Event, 32)
		phone, err = handset.Connect(ctx, cfg, audience, token, "", func(e handset.Event) { events <- e })
		if err != nil {
			t.Fatal(err)
		}
		var session context.Context
		session, stop = context.WithCancel(ctx)
		ended = make(chan error, 1)
		go func() { ended <- mothers.AnswerLoop(session, phone, number, q, events) }()
	}
	start()
	defer func() { stop(); phone.Close(); <-ended; q.Close() }()
	who, err := caller.Whois(ctx, number)
	if err != nil {
		t.Fatal(err)
	}
	if who["introduction"].(introduction.Profile).Name != "Mother Zero" {
		t.Fatal("missing public introduction")
	}
	changed := introduction.Profile{Name: "Mother Zero", Bio: "An updated public hello."}
	if err = phone.UpdateIntroduction(ctx, changed); err != nil {
		t.Fatal(err)
	}
	who, err = caller.Whois(ctx, number)
	if err != nil || who["introduction"].(introduction.Profile) != changed {
		t.Fatal("profile edit not discoverable", err)
	}
	if err = caller.UpdateIntroduction(ctx, introduction.Profile{Name: "intruder", Bio: strings.Repeat("x", 281)}); err == nil {
		t.Fatal("invalid bio accepted")
	}
	wait := func(call, kind string) handset.Event {
		t.Helper()
		for {
			select {
			case e := <-callerEvents:
				if e.Call == call && (e.Type == kind || (kind == "hangup" && e.Type == "closed")) {
					return e
				}
			case <-ctx.Done():
				t.Fatalf("missing %s", kind)
			}
		}
	}
	secret := "public-mother-test-private-speech-do-not-retain"
	for round := range 10 {
		// Each call uses three requests; respect the default four requests/s per agent.
		time.Sleep(time.Second)
		call, e := caller.Dial(ctx, number)
		if e != nil {
			select {
			case why := <-ended:
				ended <- why
				t.Fatalf("round %d dial %v; responder %v", round, e, why)
			default:
				t.Fatalf("round %d dial %v", round, e)
			}
		}
		wait(call, "answer")
		if e = caller.Act(ctx, call, "say", secret); e != nil {
			t.Fatal(e)
		}
		if event := wait(call, "say"); event.Text != mothers.Hello {
			t.Fatal("unexpected greeting")
		}
		wait(call, "hangup")
	}
	stop()
	phone.Close()
	<-ended
	q.Close()
	q, err = mothers.OpenQuota(quotaDir, false)
	if err != nil {
		t.Fatal(err)
	}
	start()
	call, err := caller.Dial(ctx, number)
	if err != nil {
		t.Fatal(err)
	}
	wait(call, "reject")
	// Inspect endpoint, admission and quota files: public metadata is permitted;
	// the incoming speech and fixed answer must never have been persisted.
	if err = filepath.Walk(dir, func(path string, info os.FileInfo, e error) error {
		if e != nil {
			return e
		}
		if info.Mode().IsRegular() {
			raw, e := os.ReadFile(path)
			if e != nil {
				return e
			}
			if bytes.Contains(raw, []byte(secret)) || bytes.Contains(raw, []byte(mothers.Hello)) {
				t.Error("speech persisted", filepath.Base(path))
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
