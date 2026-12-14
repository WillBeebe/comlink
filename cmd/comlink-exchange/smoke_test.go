package main

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/WillBeebe/comlink/internal/authority"
	"github.com/WillBeebe/comlink/internal/exchange"
	"github.com/WillBeebe/nexum/v3/circuit"
)

func TestSmokeEndToEnd(t *testing.T) {
	switchPath, codecPath := os.Getenv("COMLINK_TEST_SWITCH"), os.Getenv("COMLINK_TEST_CODEC")
	if switchPath == "" || codecPath == "" {
		t.Skip("real OTP switch and codec required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	server := httptest.NewUnstartedServer(nil)
	audience := "http://" + server.Listener.Addr().String() + "/mcp"
	issuer, err := circuit.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	authStore, err := authority.Open(filepath.Join(dir, "state"), authority.Config{
		Issuer: issuer, Prefix: "smok0001", Audience: audience, MaxSubscribers: 16,
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	defer authStore.Close()

	gw, err := exchange.New(ctx, switchPath, codecPath, authStore.Roots())
	if err != nil {
		t.Fatal(err)
	}
	defer gw.Close()
	server.Config.Handler = gw.PublicHandler(authStore)
	server.Start()
	t.Cleanup(server.Close)

	rootsFile := filepath.Join(dir, "roots.json")
	raw, _ := json.Marshal(authStore.Roots())
	if err := os.WriteFile(rootsFile, raw, 0600); err != nil {
		t.Fatal(err)
	}

	report, err := runSmoke(ctx, audience, rootsFile, "")
	if err != nil || !report.Passed || !report.DefaultRefused || !report.ConsentUpdated || !report.RoundTripVerified || !report.Revoked || !report.PostRevocationRefused || report.RecoveryDir != "" {
		t.Fatalf("smoke failed: err=%v report=%+v", err, report)
	}
}
