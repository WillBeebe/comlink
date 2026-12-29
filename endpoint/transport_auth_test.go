package endpoint

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/WillBeebe/comlink/admission"
	"github.com/WillBeebe/comlink/internal/handsettest"
	"github.com/WillBeebe/nexum/v3/circuit"
)

func TestTransportAuthValidateAndPairing(t *testing.T) {
	dir := t.TempDir()
	bundle := handsettest.GenerateMTLSBundle(t, dir)

	if (TransportAuth{}).Enabled() {
		t.Fatal("empty TransportAuth should not be enabled")
	}
	if err := (TransportAuth{}).Validate(); err != nil {
		t.Fatalf("empty TransportAuth failed Validate: %v", err)
	}

	// Pairing check: cert without key or key without cert must fail.
	if err := (TransportAuth{ClientCert: bundle.ClientCertFile}).Validate(); err == nil {
		t.Fatal("expected error when ClientCert set without ClientKey")
	}
	if err := (TransportAuth{ClientKey: bundle.ClientKeyFile}).Validate(); err == nil {
		t.Fatal("expected error when ClientKey set without ClientCert")
	}

	// Valid cert + private key succeeds.
	valid := TransportAuth{ClientCert: bundle.ClientCertFile, ClientKey: bundle.ClientKeyFile}
	if !valid.Enabled() {
		t.Fatal("expected Enabled() true")
	}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid cert+key failed: %v", err)
	}

	// Key file with loose permissions must fail.
	looseKey := filepath.Join(dir, "loose.key")
	rawKey, err := os.ReadFile(bundle.ClientKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(looseKey, rawKey, 0644); err != nil {
		t.Fatal(err)
	}
	if err := (TransportAuth{ClientCert: bundle.ClientCertFile, ClientKey: looseKey}).Validate(); err == nil {
		t.Fatal("expected error for 0644 client key")
	}

	// Symlink key or symlink cert must fail.
	symKey := filepath.Join(dir, "sym.key")
	if err := os.Symlink(bundle.ClientKeyFile, symKey); err != nil {
		t.Fatal(err)
	}
	if err := (TransportAuth{ClientCert: bundle.ClientCertFile, ClientKey: symKey}).Validate(); err == nil {
		t.Fatal("expected error for symlink client key")
	}
	symCert := filepath.Join(dir, "sym.crt")
	if err := os.Symlink(bundle.ClientCertFile, symCert); err != nil {
		t.Fatal(err)
	}
	if err := (TransportAuth{ClientCert: symCert, ClientKey: bundle.ClientKeyFile}).Validate(); err == nil {
		t.Fatal("expected error for symlink client cert")
	}

	// Mismatched cert and key must fail.
	if err := (TransportAuth{ClientCert: bundle.ClientCertFile, ClientKey: bundle.OtherKeyFile}).Validate(); err == nil {
		t.Fatal("expected error for mismatched cert and key")
	}
}

func TestAuthHeaderFileValidationAndReload(t *testing.T) {
	dir := t.TempDir()

	// Valid flat JSON 0600 file.
	hdrFile := filepath.Join(dir, "headers.json")
	if err := os.WriteFile(hdrFile, []byte(`{"X-Proxy-Token":"secret-1","Proxy-Authorization":"Bearer proxy-tok"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := (TransportAuth{AuthHeaderFile: hdrFile}).Validate(); err != nil {
		t.Fatalf("valid header file rejected: %v", err)
	}

	// Loose mode (0640 / 0644) must fail.
	if err := os.Chmod(hdrFile, 0640); err != nil {
		t.Fatal(err)
	}
	if err := (TransportAuth{AuthHeaderFile: hdrFile}).Validate(); err == nil {
		t.Fatal("expected error for 0640 auth-header-file")
	}
	if err := os.Chmod(hdrFile, 0600); err != nil {
		t.Fatal(err)
	}

	// Symlink must fail even when target is 0600.
	symFile := filepath.Join(dir, "headers-link.json")
	if err := os.Symlink(hdrFile, symFile); err != nil {
		t.Fatal(err)
	}
	if err := (TransportAuth{AuthHeaderFile: symFile}).Validate(); err == nil {
		t.Fatal("expected error for symlink auth-header-file")
	}

	// Directory must fail.
	if err := (TransportAuth{AuthHeaderFile: dir}).Validate(); err == nil {
		t.Fatal("expected error for directory auth-header-file")
	}

	// File > 16 KiB must fail; <= 16 KiB succeeds.
	oversize := filepath.Join(dir, "oversize.json")
	bigVal := strings.Repeat("a", maxAuthHeaderBytes)
	if err := os.WriteFile(oversize, []byte(fmt.Sprintf(`{"X-Big":%q}`, bigVal)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := (TransportAuth{AuthHeaderFile: oversize}).Validate(); err == nil {
		t.Fatal("expected error for >16 KiB auth-header-file")
	}

	exact := filepath.Join(dir, "exact.json")
	prefix := `{"X-Fit":"`
	suffix := `"}`
	fitVal := strings.Repeat("b", maxAuthHeaderBytes-len(prefix)-len(suffix))
	if err := os.WriteFile(exact, []byte(prefix+fitVal+suffix), 0600); err != nil {
		t.Fatal(err)
	}
	if err := (TransportAuth{AuthHeaderFile: exact}).Validate(); err != nil {
		t.Fatalf("exact 16 KiB auth-header-file failed: %v", err)
	}

	// Dynamic update picked up across RoundTrip calls.
	var seen []string
	base := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		seen = append(seen, r.Header.Get("X-Proxy-Token"))
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(""))}, nil
	})
	rt, err := (TransportAuth{AuthHeaderFile: hdrFile}).wrapRoundTripper(base)
	if err != nil {
		t.Fatal(err)
	}
	req1, _ := http.NewRequest(http.MethodGet, "https://example.invalid/mcp", nil)
	resp1, err := rt.RoundTrip(req1)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp1.Body.Close()

	if err := os.WriteFile(hdrFile, []byte(`{"X-Proxy-Token":"secret-2"}`), 0600); err != nil {
		t.Fatal(err)
	}
	req2, _ := http.NewRequest(http.MethodGet, "https://example.invalid/mcp", nil)
	resp2, err := rt.RoundTrip(req2)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp2.Body.Close()
	if len(seen) != 2 || seen[0] != "secret-1" || seen[1] != "secret-2" {
		t.Fatalf("unexpected rotated file header values: %v", seen)
	}
}

func TestAuthHeaderCmdValidationExecutionBoundsAndCache(t *testing.T) {
	dir := t.TempDir()

	// Relative path rejected.
	if err := (TransportAuth{AuthHeaderCmd: "relative-helper.sh"}).Validate(); err == nil {
		t.Fatal("expected error for relative auth-header-cmd")
	}

	// Shell args / non-executable file rejected.
	nonExec := filepath.Join(dir, "nonexec.sh")
	if err := os.WriteFile(nonExec, []byte("#!/bin/sh\necho '{\"X-A\":\"1\"}'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := (TransportAuth{AuthHeaderCmd: nonExec}).Validate(); err == nil {
		t.Fatal("expected error for non-executable auth-header-cmd")
	}
	if err := (TransportAuth{AuthHeaderCmd: "/bin/echo hello"}).Validate(); err == nil {
		t.Fatal("expected error when args/shell command passed in auth-header-cmd")
	}

	// Valid executable outputting envelope with ttl_seconds caches calls.
	counterFile := filepath.Join(dir, "count.txt")
	cmdScript := filepath.Join(dir, "helper.sh")
	scriptBody := fmt.Sprintf("#!/bin/sh\necho x >> %q\nprintf '{\"headers\":{\"X-Proxy-Cmd\":\"from-cmd\"},\"ttl_seconds\":30}\\n'\n", counterFile)
	if err := os.WriteFile(cmdScript, []byte(scriptBody), 0700); err != nil {
		t.Fatal(err)
	}
	if err := (TransportAuth{AuthHeaderCmd: cmdScript}).Validate(); err != nil {
		t.Fatalf("valid auth-header-cmd failed Validate: %v", err)
	}

	var gotHeaders []string
	rt, err := (TransportAuth{AuthHeaderCmd: cmdScript}).wrapRoundTripper(roundTripFunc(func(r *http.Request) (*http.Response, error) {
		gotHeaders = append(gotHeaders, r.Header.Get("X-Proxy-Cmd"))
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(""))}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		req, _ := http.NewRequest(http.MethodPost, "https://example.invalid/mcp", nil)
		resp, err := rt.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
	}
	rawCount, err := os.ReadFile(counterFile)
	if err != nil {
		t.Fatal(err)
	}
	if lines := strings.Count(string(rawCount), "x"); lines != 1 {
		t.Fatalf("expected ttl_seconds cache to invoke script once, ran %d times", lines)
	}
	if len(gotHeaders) != 3 || gotHeaders[0] != "from-cmd" || gotHeaders[2] != "from-cmd" {
		t.Fatalf("unexpected cached headers: %v", gotHeaders)
	}

	// Deterministic TTL expiration and clamping check via authHeaderProvider.
	now := time.Unix(1000, 0)
	var execCalls int
	provider := &authHeaderProvider{
		authHeaderCmd: cmdScript,
		now:           func() time.Time { return now },
		execCmd: func(_ context.Context, _ string) ([]byte, error) {
			execCalls++
			return []byte(fmt.Sprintf(`{"headers":{"X-Gen":"%d"},"ttl_seconds":999999}`, execCalls)), nil
		},
	}
	h1, err := provider.resolve(context.Background())
	if err != nil || h1["X-Gen"] != "1" {
		t.Fatalf("first resolve failed: %v %v", h1, err)
	}
	now = now.Add(59 * time.Second)
	h2, err := provider.resolve(context.Background())
	if err != nil || h2["X-Gen"] != "1" || execCalls != 1 {
		t.Fatalf("expected clamped 60s cache hit at +59s, got %v err=%v calls=%d", h2, err, execCalls)
	}
	now = now.Add(2 * time.Second) // +61s total, past maxAuthCmdCacheTTL (60s)
	h3, err := provider.resolve(context.Background())
	if err != nil || h3["X-Gen"] != "2" || execCalls != 2 {
		t.Fatalf("expected cache refresh after 60s cap, got %v err=%v calls=%d", h3, err, execCalls)
	}

	// Oversized stdout (> 16 KiB) must fail closed.
	bigScript := filepath.Join(dir, "big.sh")
	bigBody := fmt.Sprintf("#!/bin/sh\npython3 -c 'import json; print(json.dumps({\"X-Big\": \"a\" * %d}))'\n", maxAuthHeaderBytes)
	if err := os.WriteFile(bigScript, []byte(bigBody), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := runAuthHeaderCmd(context.Background(), bigScript); err == nil {
		t.Fatal("expected error when auth-header-cmd stdout exceeds 16 KiB")
	}

	// Failing exit code must fail closed.
	failScript := filepath.Join(dir, "fail.sh")
	if err := os.WriteFile(failScript, []byte("#!/bin/sh\necho denied >&2\nexit 1\n"), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := runAuthHeaderCmd(context.Background(), failScript); err == nil {
		t.Fatal("expected error on non-zero exit code")
	}
}

func TestAuthHeaderCmdTimeoutBounded(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	slowScript := filepath.Join(dir, "slow.sh")
	if err := os.WriteFile(slowScript, []byte("#!/bin/sh\nsleep 15\necho '{\"X-Slow\":\"1\"}'\n"), 0700); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_, err := runAuthHeaderCmd(context.Background(), slowScript)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected timeout error for slow auth-header-cmd")
	}
	if elapsed > 8*time.Second {
		t.Fatalf("auth-header-cmd timeout took too long: %v", elapsed)
	}
}

func TestCustomHeaderProtectionAndInjectionRejection(t *testing.T) {
	badPayloads := []struct {
		name string
		raw  string
	}{
		{"empty_payload", ``},
		{"null_payload", `null`},
		{"array_payload", `["X-A"]`},
		{"trailing_json", `{"X-A":"1"}{"X-B":"2"}`},
		{"non_string_value", `{"X-A":123}`},
		{"null_header_value", `{"X-A":null}`},
		{"protected_authorization", `{"Authorization":"Bearer spoofed"}`},
		{"protected_authorization_lower", `{"authorization":"Bearer spoofed"}`},
		{"protected_host", `{"Host":"evil.example"}`},
		{"protected_content_length", `{"Content-Length":"99"}`},
		{"protected_transfer_encoding", `{"Transfer-Encoding":"chunked"}`},
		{"protected_connection", `{"Connection":"close"}`},
		{"protected_upgrade", `{"Upgrade":"websocket"}`},
		{"empty_header_name", `{"":"val"}`},
		{"space_in_name", `{"X Bad":"val"}`},
		{"colon_in_name", `{"X:Bad":"val"}`},
		{"crlf_in_name", `{"X-Bad\r\nInjected":"val"}`},
		{"empty_header_value", `{"X-Empty":""}`},
		{"whitespace_header_value", `{"X-Space":"   "}`},
		{"leading_space_value", `{"X-Lead":" val"}`},
		{"crlf_in_value", `{"X-Inject":"ok\r\nAuthorization: Bearer evil"}`},
		{"lf_in_value", `{"X-Inject":"ok\nEvil: 1"}`},
		{"cr_in_value", `{"X-Inject":"ok\rEvil: 1"}`},
		{"nul_in_value", `{"X-Inject":"ok\u0000evil"}`},
		{"duplicate_canonical_name", `{"x-dup":"1","X-Dup":"2"}`},
		{"bad_envelope_field", `{"headers":{"X-A":"1"},"extra":"nope"}`},
		{"negative_ttl", `{"headers":{"X-A":"1"},"ttl_seconds":-1}`},
		{"string_ttl", `{"headers":{"X-A":"1"},"ttl_seconds":"10"}`},
		{"null_headers_envelope", `{"headers":null}`},
	}
	for _, tc := range badPayloads {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := parseAuthHeaderPayload([]byte(tc.raw)); err == nil {
				t.Fatalf("expected error for payload %s (%s)", tc.name, tc.raw)
			}
		})
	}

	// Literal header named "headers" with a string value remains valid flat JSON.
	hdrs, ttl, err := parseAuthHeaderPayload([]byte(`{"headers":"string-val","X-Proxy":"ok"}`))
	if err != nil || ttl != 0 || hdrs["Headers"] != "string-val" || hdrs["X-Proxy"] != "ok" {
		t.Fatalf("literal string headers map failed: %v ttl=%v err=%v", hdrs, ttl, err)
	}

	// Verify authTransport + proxyAuthTransport preserves Comlink bearer token.
	dir := t.TempDir()
	hdrFile := filepath.Join(dir, "proxy.json")
	if err := os.WriteFile(hdrFile, []byte(`{"X-Proxy-Auth":"proxy-secret","Proxy-Authorization":"Basic dGVzdA=="}`), 0600); err != nil {
		t.Fatal(err)
	}
	var gotAuth, gotProxy, gotProxyAuth, gotHost string
	rt, err := (TransportAuth{AuthHeaderFile: hdrFile}).wrapRoundTripper(roundTripFunc(func(r *http.Request) (*http.Response, error) {
		gotAuth = r.Header.Get("Authorization")
		gotProxy = r.Header.Get("X-Proxy-Auth")
		gotProxyAuth = r.Header.Get("Proxy-Authorization")
		gotHost = r.Host
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(""))}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	at := authTransport{base: rt, token: newTokenStore("comlink-live-bearer")}
	req, _ := http.NewRequest(http.MethodPost, "https://exchange.example/mcp", nil)
	resp, err := at.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if gotAuth != "Bearer comlink-live-bearer" || gotProxy != "proxy-secret" || gotProxyAuth != "Basic dGVzdA==" || gotHost != "exchange.example" {
		t.Fatalf("unexpected headers: auth=%q proxy=%q proxyAuth=%q host=%q", gotAuth, gotProxy, gotProxyAuth, gotHost)
	}
}

func TestEnrollmentAndPhoneMTLSWithCustomHeaders(t *testing.T) {
	dir := t.TempDir()
	bundle := handsettest.GenerateMTLSBundle(t, dir)

	hdrFile := filepath.Join(dir, "proxy-headers.json")
	if err := os.WriteFile(hdrFile, []byte(`{"X-Proxy-Auth":"proxy-file-secret"}`), 0600); err != nil {
		t.Fatal(err)
	}
	cmdScript := filepath.Join(dir, "proxy-cmd.sh")
	if err := os.WriteFile(cmdScript, []byte("#!/bin/sh\nprintf '{\"headers\":{\"X-Proxy-Cmd\":\"proxy-cmd-secret\"},\"ttl_seconds\":30}\\n'\n"), 0700); err != nil {
		t.Fatal(err)
	}

	mother, err := circuit.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	expectedToken := strings.Repeat("ab", 32)
	srv := handsettest.StartMTLSProxyAndExchange(t, bundle, mother, map[string]string{
		"X-Proxy-Auth": "proxy-file-secret",
		"X-Proxy-Cmd":  "proxy-cmd-secret",
	}, expectedToken)

	// Also require X-Proxy-Cmd on the handler by wrapping or verifying both file and cmd:
	// First test with combined file + cmd auth on EnrollmentOperationWithAuth + ConnectWithOptions.
	rootsPath := filepath.Join(dir, "roots.json")
	mpub, _ := mother.Public()
	rootsData, _ := json.Marshal(map[string]string{"mother00": base64.StdEncoding.EncodeToString(mpub.Signing)})
	if err := os.WriteFile(rootsPath, rootsData, 0600); err != nil {
		t.Fatal(err)
	}
	profilePath := filepath.Join(dir, "handset.json")

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// Baseline without TransportAuth must fail against mTLS proxy.
	if _, _, err := Enroll(ctx, profilePath, rootsPath, srv.URL, bundle.CAFile); err == nil {
		t.Fatal("expected Enroll without TransportAuth to fail against mTLS server")
	}

	auth := TransportAuth{
		ClientCert:     bundle.ClientCertFile,
		ClientKey:      bundle.ClientKeyFile,
		AuthHeaderFile: hdrFile,
		AuthHeaderCmd:  cmdScript,
	}
	cfg, tok, err := EnrollWithAuth(ctx, profilePath, rootsPath, srv.URL, bundle.CAFile, auth)
	if err != nil {
		t.Fatalf("EnrollWithAuth failed: %v", err)
	}
	if tok != expectedToken || cfg.SubscriberID == "" {
		t.Fatalf("unexpected enroll result: tok=%q sub=%q", tok, cfg.SubscriberID)
	}

	// Phone without TransportAuth must fail against mTLS proxy.
	if _, err := Connect(ctx, cfg, srv.URL, tok, bundle.CAFile, nil); err == nil {
		t.Fatal("expected Connect without TransportAuth to fail against mTLS server")
	}

	// Phone with TransportAuth connects over TLS 1.3 + mTLS + custom headers and preserves bearer token.
	var refreshCalls atomic.Int32
	phone, err := ConnectWithOptions(ctx, cfg, srv.URL, tok, bundle.CAFile, nil, ConnectOptions{
		TransportAuth:  auth,
		TokenExpiresAt: time.Now().Add(30 * time.Millisecond),
		TokenRefresh: func(rctx context.Context) (string, time.Time, error) {
			refreshCalls.Add(1)
			return RefreshWithAuth(rctx, cfg, srv.URL, bundle.CAFile, auth)
		},
	})
	if err != nil {
		t.Fatalf("ConnectWithOptions with TransportAuth failed: %v", err)
	}
	defer phone.Close()

	res, err := phone.Whois(ctx, cfg.Credential.Number)
	if err != nil || res["online"] != true {
		t.Fatalf("Whois over mTLS failed: res=%v err=%v", res, err)
	}

	// Wait briefly to confirm proactive RefreshWithAuth also works over mTLS + headers.
	deadline := time.Now().Add(3 * time.Second)
	for refreshCalls.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if refreshCalls.Load() == 0 {
		t.Fatal("expected TokenRefresh via RefreshWithAuth to execute")
	}

	// Policy and revoke operations via EnrollmentOperationWithAuth also work over mTLS + headers.
	pol := admission.CallPolicy{Incoming: true, AllowUnknown: false, Allowed: []string{cfg.Credential.Number}, Blocked: []string{}}
	polOut, err := EnrollmentOperationWithAuth(ctx, cfg, srv.URL, bundle.CAFile, "policy", cfg.SubscriberID, &pol, auth)
	if err != nil || polOut.Policy.AllowUnknown {
		t.Fatalf("policy EnrollmentOperationWithAuth failed: %+v err=%v", polOut, err)
	}
	revOut, err := EnrollmentOperationWithAuth(ctx, cfg, srv.URL, bundle.CAFile, "revoke", cfg.SubscriberID, nil, auth)
	if err != nil || !revOut.Revoked {
		t.Fatalf("revoke EnrollmentOperationWithAuth failed: %+v err=%v", revOut, err)
	}

	srv.Mu.Lock()
	defer srv.Mu.Unlock()
	if srv.EnrollReq < 3 || srv.MCPReq < 2 {
		t.Fatalf("expected multiple mTLS requests on both /enroll/mcp (%d) and /mcp (%d)", srv.EnrollReq, srv.MCPReq)
	}
	for _, v := range srv.SeenTLS {
		if v != tls.VersionTLS13 {
			t.Fatalf("expected TLS 1.3, got %x", v)
		}
	}
}
