package handset

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/WillBeebe/comlink/internal/admission"
	"github.com/WillBeebe/nexum/v3/circuit"
	"github.com/WillBeebe/nexum/v3/identity"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type testMTLSBundle struct {
	caFile         string
	caPool         *x509.CertPool
	serverCert     tls.Certificate
	clientCertFile string
	clientKeyFile  string
	otherCertFile  string
	otherKeyFile   string
}

func generateTestMTLSBundle(t *testing.T, dir string) testMTLSBundle {
	t.Helper()
	now := time.Now().Add(-time.Minute)

	genKey := func() *ecdsa.PrivateKey {
		t.Helper()
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	writePEM := func(path, typ string, der []byte, mode os.FileMode) {
		t.Helper()
		b := pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
		if err := os.WriteFile(path, b, mode); err != nil {
			t.Fatal(err)
		}
	}

	caKey := genKey()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-proxy-ca"},
		NotBefore:             now,
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caPool := x509.NewCertPool()
	caPool.AddCert(caCert)
	caFile := filepath.Join(dir, "ca.pem")
	writePEM(caFile, "CERTIFICATE", caDER, 0644)

	srvKey := genKey()
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
		NotBefore:    now,
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	srvKeyDER, err := x509.MarshalECPrivateKey(srvKey)
	if err != nil {
		t.Fatal(err)
	}
	srvCert, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: srvKeyDER}),
	)
	if err != nil {
		t.Fatal(err)
	}

	makeClient := func(name string, serial int64) (string, string) {
		ck := genKey()
		ct := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: name},
			NotBefore:    now,
			NotAfter:     now.Add(24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}
		cder, err := x509.CreateCertificate(rand.Reader, ct, caCert, &ck.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		ckder, err := x509.MarshalECPrivateKey(ck)
		if err != nil {
			t.Fatal(err)
		}
		cf := filepath.Join(dir, name+".crt")
		kf := filepath.Join(dir, name+".key")
		writePEM(cf, "CERTIFICATE", cder, 0644)
		writePEM(kf, "EC PRIVATE KEY", ckder, 0600)
		return cf, kf
	}

	clientCertFile, clientKeyFile := makeClient("handset-client", 3)
	otherCertFile, otherKeyFile := makeClient("other-client", 4)

	return testMTLSBundle{
		caFile:         caFile,
		caPool:         caPool,
		serverCert:     srvCert,
		clientCertFile: clientCertFile,
		clientKeyFile:  clientKeyFile,
		otherCertFile:  otherCertFile,
		otherKeyFile:   otherKeyFile,
	}
}

func TestTransportAuthValidateAndPairing(t *testing.T) {
	dir := t.TempDir()
	bundle := generateTestMTLSBundle(t, dir)

	if (TransportAuth{}).Enabled() {
		t.Fatal("empty TransportAuth should not be enabled")
	}
	if err := (TransportAuth{}).Validate(); err != nil {
		t.Fatalf("empty TransportAuth failed Validate: %v", err)
	}

	// Pairing check: cert without key or key without cert must fail.
	if err := (TransportAuth{ClientCert: bundle.clientCertFile}).Validate(); err == nil {
		t.Fatal("expected error when ClientCert set without ClientKey")
	}
	if err := (TransportAuth{ClientKey: bundle.clientKeyFile}).Validate(); err == nil {
		t.Fatal("expected error when ClientKey set without ClientCert")
	}

	// Valid cert + private key succeeds.
	valid := TransportAuth{ClientCert: bundle.clientCertFile, ClientKey: bundle.clientKeyFile}
	if !valid.Enabled() {
		t.Fatal("expected Enabled() true")
	}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid cert+key failed: %v", err)
	}

	// Key file with loose permissions must fail.
	looseKey := filepath.Join(dir, "loose.key")
	rawKey, err := os.ReadFile(bundle.clientKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(looseKey, rawKey, 0644); err != nil {
		t.Fatal(err)
	}
	if err := (TransportAuth{ClientCert: bundle.clientCertFile, ClientKey: looseKey}).Validate(); err == nil {
		t.Fatal("expected error for 0644 client key")
	}

	// Symlink key or symlink cert must fail.
	symKey := filepath.Join(dir, "sym.key")
	if err := os.Symlink(bundle.clientKeyFile, symKey); err != nil {
		t.Fatal(err)
	}
	if err := (TransportAuth{ClientCert: bundle.clientCertFile, ClientKey: symKey}).Validate(); err == nil {
		t.Fatal("expected error for symlink client key")
	}
	symCert := filepath.Join(dir, "sym.crt")
	if err := os.Symlink(bundle.clientCertFile, symCert); err != nil {
		t.Fatal(err)
	}
	if err := (TransportAuth{ClientCert: symCert, ClientKey: bundle.clientKeyFile}).Validate(); err == nil {
		t.Fatal("expected error for symlink client cert")
	}

	// Mismatched cert and key must fail.
	if err := (TransportAuth{ClientCert: bundle.clientCertFile, ClientKey: bundle.otherKeyFile}).Validate(); err == nil {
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

type mTLSTestServer struct {
	server    *httptest.Server
	url       string
	mu        sync.Mutex
	enrollReq int
	mcpReq    int
	seenAuth  []string
	seenTLS   []uint16
}

func startMTLSProxyAndExchange(t *testing.T, bundle testMTLSBundle, mother circuit.Identity, expectedHeaders map[string]string, expectedToken string) *mTLSTestServer {
	t.Helper()
	mpub, _ := mother.Public()
	roots := map[string]string{"mother00": base64.StdEncoding.EncodeToString(mpub.Signing)}

	st := &mTLSTestServer{}

	// /enroll/mcp server
	enrollSrv := mcp.NewServer(&mcp.Implementation{Name: "test-enroll", Version: "1"}, &mcp.ServerOptions{
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	var mu sync.Mutex
	challenges := map[string]admission.Challenge{}
	credentials := map[string]circuit.Credential{}
	subscribers := map[string]string{}
	policies := map[string]admission.CallPolicy{}

	anySchema := json.RawMessage(`{"type":"object","additionalProperties":true}`)
	mcp.AddTool(enrollSrv, &mcp.Tool{Name: "identity.challenge", Description: "challenge", InputSchema: anySchema}, func(_ context.Context, _ *mcp.CallToolRequest, req admission.ChallengeRequest) (*mcp.CallToolResult, any, error) {
		now := time.Now().UTC()
		mu.Lock()
		defer mu.Unlock()
		subID := req.SubscriberID
		if subID == "" {
			sum := sha256.Sum256(req.Owner.Signing)
			subID = hex.EncodeToString(sum[:])
		}
		cred, ok := credentials[subID]
		if !ok {
			num := "mother00" + strings.Repeat("a", 120)
			var err error
			cred, err = circuit.Mint(mother, num, req.Owner)
			if err != nil {
				return nil, nil, err
			}
			credentials[subID] = cred
			subscribers[subID] = cred.Number
			policies[subID] = admission.CallPolicy{Incoming: true, AllowUnknown: true, Allowed: []string{}, Blocked: []string{}}
		}
		cidRaw := make([]byte, 32)
		_, _ = rand.Read(cidRaw)
		ch := admission.Challenge{
			Version:      1,
			Generation:   1,
			ID:           hex.EncodeToString(cidRaw),
			Purpose:      req.Purpose,
			Audience:     req.Audience,
			Owner:        req.Owner,
			SubscriberID: subID,
			Credential:   cred,
			Policy:       req.Policy,
			Issuer:       mpub,
			At:           now,
			ExpiresAt:    now.Add(admission.ChallengeTTL),
		}
		if req.Purpose == "enroll" || req.Purpose == "access" || req.Purpose == "refresh" {
			ep, err := identity.FromComlink(cred, roots)
			if err != nil {
				return nil, nil, err
			}
			ref := identity.Reference{Namespace: admission.SubjectNamespace, Authority: mpub.ID(), ID: subID}
			draft, err := identity.Draft(mpub, ref, req.Audience, []identity.Endpoint{ep}, now, admission.BindingTTL)
			if err != nil {
				return nil, nil, err
			}
			signed, err := draft.Countersign(mother)
			if err != nil {
				return nil, nil, err
			}
			ch.Binding = &signed
		}
		unsigned := ch
		unsigned.Signature = nil
		raw, _ := json.Marshal(unsigned)
		ch.Signature = ed25519.Sign(mother.Signing, append([]byte(admission.DomainPrefix+"challenge\x00"), raw...))
		challenges[ch.ID] = ch
		return nil, ch, nil
	})

	mcp.AddTool(enrollSrv, &mcp.Tool{Name: "identity.complete", Description: "complete", InputSchema: anySchema}, func(_ context.Context, _ *mcp.CallToolRequest, comp admission.Completion) (*mcp.CallToolResult, any, error) {
		mu.Lock()
		defer mu.Unlock()
		ch, ok := challenges[comp.ChallengeID]
		if !ok {
			return nil, nil, errors.New("unknown challenge")
		}
		delete(challenges, comp.ChallengeID)
		pol := policies[ch.SubscriberID]
		if ch.Policy != nil {
			pol = *ch.Policy
			policies[ch.SubscriberID] = pol
		}
		out := admission.Enrollment{
			SubscriberID: ch.SubscriberID,
			Credential:   ch.Credential,
			Policy:       pol,
		}
		if ch.Purpose == "revoke" {
			out.Revoked = true
		} else {
			if ch.Binding != nil {
				signed, err := ch.Binding.WithSignature(ch.Owner.ID(), comp.BindingSignature)
				if err != nil {
					return nil, nil, err
				}
				active, err := signed.VerifiedActive()
				if err != nil {
					return nil, nil, err
				}
				out.Binding = active
			}
			out.AccessToken = expectedToken
			out.ExpiresAt = time.Now().UTC().Add(admission.AccessTTL)
		}
		return nil, out, nil
	})

	enrollHandler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return enrollSrv }, &mcp.StreamableHTTPOptions{JSONResponse: true})

	exch := newV3TestExchange(roots)
	mcpHandler := exch.handler()

	proxyMux := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
			http.Error(w, "mTLS required", http.StatusUnauthorized)
			return
		}
		if r.TLS.Version != tls.VersionTLS13 {
			http.Error(w, "TLS 1.3 required", http.StatusForbidden)
			return
		}
		for k, want := range expectedHeaders {
			if got := r.Header.Get(k); got != want {
				http.Error(w, "missing proxy auth header "+k, http.StatusProxyAuthRequired)
				return
			}
		}
		switch r.URL.Path {
		case "/enroll/mcp":
			st.mu.Lock()
			st.enrollReq++
			st.seenTLS = append(st.seenTLS, r.TLS.Version)
			st.mu.Unlock()
			enrollHandler.ServeHTTP(w, r)
		case "/mcp":
			auth := r.Header.Get("Authorization")
			if auth != "Bearer "+expectedToken {
				http.Error(w, "missing or invalid bearer token", http.StatusUnauthorized)
				return
			}
			st.mu.Lock()
			st.mcpReq++
			st.seenAuth = append(st.seenAuth, auth)
			st.seenTLS = append(st.seenTLS, r.TLS.Version)
			st.mu.Unlock()
			mcpHandler.ServeHTTP(w, r)
		default:
			http.NotFound(w, r)
		}
	})

	srv := httptest.NewUnstartedServer(proxyMux)
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{bundle.serverCert},
		ClientCAs:    bundle.caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	st.server = srv
	st.url = srv.URL + "/mcp"
	return st
}

func TestEnrollmentAndPhoneMTLSWithCustomHeaders(t *testing.T) {
	dir := t.TempDir()
	bundle := generateTestMTLSBundle(t, dir)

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
	srv := startMTLSProxyAndExchange(t, bundle, mother, map[string]string{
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
	if _, _, err := Enroll(ctx, profilePath, rootsPath, srv.url, bundle.caFile); err == nil {
		t.Fatal("expected Enroll without TransportAuth to fail against mTLS server")
	}

	auth := TransportAuth{
		ClientCert:     bundle.clientCertFile,
		ClientKey:      bundle.clientKeyFile,
		AuthHeaderFile: hdrFile,
		AuthHeaderCmd:  cmdScript,
	}
	cfg, tok, err := EnrollWithAuth(ctx, profilePath, rootsPath, srv.url, bundle.caFile, auth)
	if err != nil {
		t.Fatalf("EnrollWithAuth failed: %v", err)
	}
	if tok != expectedToken || cfg.SubscriberID == "" {
		t.Fatalf("unexpected enroll result: tok=%q sub=%q", tok, cfg.SubscriberID)
	}

	// Phone without TransportAuth must fail against mTLS proxy.
	if _, err := Connect(ctx, cfg, srv.url, tok, bundle.caFile, nil); err == nil {
		t.Fatal("expected Connect without TransportAuth to fail against mTLS server")
	}

	// Phone with TransportAuth connects over TLS 1.3 + mTLS + custom headers and preserves bearer token.
	var refreshCalls atomic.Int32
	phone, err := ConnectWithOptions(ctx, cfg, srv.url, tok, bundle.caFile, nil, ConnectOptions{
		TransportAuth:  auth,
		TokenExpiresAt: time.Now().Add(30 * time.Millisecond),
		TokenRefresh: func(rctx context.Context) (string, time.Time, error) {
			refreshCalls.Add(1)
			return RefreshWithAuth(rctx, cfg, srv.url, bundle.caFile, auth)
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
	polOut, err := EnrollmentOperationWithAuth(ctx, cfg, srv.url, bundle.caFile, "policy", cfg.SubscriberID, &pol, auth)
	if err != nil || polOut.Policy.AllowUnknown {
		t.Fatalf("policy EnrollmentOperationWithAuth failed: %+v err=%v", polOut, err)
	}
	revOut, err := EnrollmentOperationWithAuth(ctx, cfg, srv.url, bundle.caFile, "revoke", cfg.SubscriberID, nil, auth)
	if err != nil || !revOut.Revoked {
		t.Fatalf("revoke EnrollmentOperationWithAuth failed: %+v err=%v", revOut, err)
	}

	srv.mu.Lock()
	defer srv.mu.Unlock()
	if srv.enrollReq < 3 || srv.mcpReq < 2 {
		t.Fatalf("expected multiple mTLS requests on both /enroll/mcp (%d) and /mcp (%d)", srv.enrollReq, srv.mcpReq)
	}
	for _, v := range srv.seenTLS {
		if v != tls.VersionTLS13 {
			t.Fatalf("expected TLS 1.3, got %x", v)
		}
	}
}

func TestServeProviderWithAuthMTLS(t *testing.T) {
	dir := t.TempDir()
	bundle := generateTestMTLSBundle(t, dir)

	// Invalid auth must fail ServePairedWithAuth and ServePairedWithHeightAndAuth immediately before stdio.
	if err := ServePairedWithAuth(context.Background(), filepath.Join(dir, "handset.json"), filepath.Join(dir, "roots.json"), "https://127.0.0.1/mcp", bundle.caFile, 1, nil, TransportAuth{ClientCert: bundle.clientCertFile}); err == nil {
		t.Fatal("expected ServePairedWithAuth to fail on unpaired client cert")
	}
	if err := ServePairedWithHeightAndAuth(context.Background(), filepath.Join(dir, "handset.json"), filepath.Join(dir, "roots.json"), "https://127.0.0.1/mcp", bundle.caFile, 1, nil, func() uint64 { return 1 }, TransportAuth{ClientCert: bundle.clientCertFile}); err == nil {
		t.Fatal("expected ServePairedWithHeightAndAuth to fail on unpaired client cert")
	}

	hdrFile := filepath.Join(dir, "mcp-headers.json")
	if err := os.WriteFile(hdrFile, []byte(`{"X-Proxy-MCP":"mcp-secret"}`), 0600); err != nil {
		t.Fatal(err)
	}
	mother, err := circuit.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	expectedToken := strings.Repeat("cd", 32)
	srv := startMTLSProxyAndExchange(t, bundle, mother, map[string]string{
		"X-Proxy-MCP": "mcp-secret",
	}, expectedToken)

	mpub, _ := mother.Public()
	rootsPath := filepath.Join(dir, "roots.json")
	rootsData, _ := json.Marshal(map[string]string{"mother00": base64.StdEncoding.EncodeToString(mpub.Signing)})
	if err := os.WriteFile(rootsPath, rootsData, 0600); err != nil {
		t.Fatal(err)
	}
	profilePath := filepath.Join(dir, "handset.json")
	auth := TransportAuth{
		ClientCert:     bundle.clientCertFile,
		ClientKey:      bundle.clientKeyFile,
		AuthHeaderFile: hdrFile,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	ct, st := mcp.NewInMemoryTransports()
	serveErr := make(chan error, 1)
	go func() {
		serveErr <- serveProviderWithRefreshAndAuth(ctx, func(rctx context.Context) (Config, string, time.Time, error) {
			return enrollWithExpiry(rctx, profilePath, rootsPath, srv.url, bundle.caFile, auth, nil)
		}, func(rctx context.Context, cfg Config) (string, time.Time, error) {
			return RefreshWithAuth(rctx, cfg, srv.url, bundle.caFile, auth)
		}, srv.url, bundle.caFile, st, nil, 2, auth, profilePath)
	}()

	client := mcp.NewClient(&mcp.Implementation{Name: "test-mcp-client", Version: "1"}, &mcp.ClientOptions{
		Capabilities: RuntimeCapabilities(),
	})
	cs, err := client.Connect(ctx, ct, nil)
	if err != nil {
		t.Fatalf("client connect failed: %v", err)
	}
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "register", Arguments: map[string]any{}})
	if err != nil || res.IsError {
		t.Fatalf("register over mTLS MCP failed: res=%+v err=%v", res, err)
	}
	_ = cs.Close()
	cancel()
	if err := <-serveErr; err != nil && !errors.Is(err, context.Canceled) {
		t.Fatalf("serveProviderWithRefreshAndAuth exited with error: %v", err)
	}
}

func TestTransportAuthResolveAudience(t *testing.T) {
	cases := []struct {
		name     string
		audience string
		endpoint string
		want     string
		wantErr  bool
	}{
		{"unset_returns_endpoint", "", "https://relay.example/mcp", "https://relay.example/mcp", false},
		{"matching_https", "https://relay.example/mcp", "https://relay.example/mcp", "https://relay.example/mcp", false},
		{"loopback_http_override", "https://relay.example/mcp", "http://127.0.0.1:7445/mcp", "https://relay.example/mcp", false},
		{"loopback_ipv6_override", "https://relay.example/mcp", "http://[::1]:7445/mcp", "https://relay.example/mcp", false},
		{"remote_mismatch_rejected", "https://relay.example/mcp", "https://other.example/mcp", "", true},
		{"http_audience_rejected", "http://127.0.0.1:7445/mcp", "http://127.0.0.1:7445/mcp", "", true},
		{"bad_path_rejected", "https://relay.example/other", "http://127.0.0.1:7445/mcp", "", true},
		{"query_rejected", "https://relay.example/mcp?x=1", "http://127.0.0.1:7445/mcp", "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := (TransportAuth{Audience: tc.audience}).ResolveAudience(tc.endpoint)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("ResolveAudience(%q, %q) = %q, want error", tc.audience, tc.endpoint, got)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("ResolveAudience(%q, %q) = (%q, %v), want (%q, nil)", tc.audience, tc.endpoint, got, err, tc.want)
			}
		})
	}
}

func TestTransportAuthAudienceOverrideRejectsRemoteBeforeDial(t *testing.T) {
	dir := t.TempDir()
	rootsPath := filepath.Join(dir, "roots.json")
	if err := os.WriteFile(rootsPath, []byte(`{"mother00":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}`), 0600); err != nil {
		t.Fatal(err)
	}
	auth := TransportAuth{Audience: "https://relay.example/mcp"}
	_, _, err := EnrollWithAuth(context.Background(), filepath.Join(dir, "handset.json"), rootsPath, "https://other.example/mcp", "", auth)
	if err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Fatalf("EnrollWithAuth error = %v, want loopback audience error", err)
	}
}
