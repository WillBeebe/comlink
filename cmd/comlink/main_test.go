package main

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
	"testing"
	"time"

	"github.com/WillBeebe/comlink/internal/admission"
	"github.com/WillBeebe/comlink/internal/handset"
	"github.com/WillBeebe/nexum/v3/circuit"
	"github.com/WillBeebe/nexum/v3/identity"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestSetupPreservesIdentityAndPins(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if e := run([]string{"setup", "--state", dir}); e != nil {
		t.Fatal(e)
	}
	profile := filepath.Join(dir, "handset.json")
	if _, e := os.Stat(profile); !os.IsNotExist(e) {
		t.Fatal("setup created an identity")
	}
	if e := os.WriteFile(profile, []byte("private fixture"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := run([]string{"setup", "--state", dir}); e != nil {
		t.Fatal(e)
	}
	got, _ := os.ReadFile(profile)
	if string(got) != "private fixture" {
		t.Fatal("profile changed")
	}
	if e := os.WriteFile(filepath.Join(dir, "roots.json"), []byte("{}"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := run([]string{"setup", "--state", dir}); e == nil {
		t.Fatal("silently changed roots")
	}
}
func TestSetupRefusesUnsafeStateAndServerCommands(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if e := os.Mkdir(dir, 0755); e != nil {
		t.Fatal(e)
	}
	if e := run([]string{"setup", "--state", dir}); e == nil {
		t.Fatal("unsafe permissions")
	}
	for _, command := range []string{"serve", "serve-public", "public-init", "mother", "codec", "suspend"} {
		if e := run([]string{command}); e == nil {
			t.Fatal(command)
		}
	}
	for _, bad := range []string{"0", "129", "-1"} {
		if e := run([]string{"mcp", "--max-calls", bad}); e == nil {
			t.Fatalf("expected invalid max-calls %s to fail", bad)
		}
	}
}

func TestProxyAuthFlagsAndEnvAcrossCommands(t *testing.T) {
	dir := t.TempDir()
	bundle := generateCmdMTLSBundle(t, dir)

	hdrFile := filepath.Join(dir, "headers.json")
	if err := os.WriteFile(hdrFile, []byte(`{"X-Proxy-Token":"cli-file-token"}`), 0600); err != nil {
		t.Fatal(err)
	}
	badHdrFile := filepath.Join(dir, "bad-headers.json")
	if err := os.WriteFile(badHdrFile, []byte(`{"X-Proxy-Token":"cli-file-token"}`), 0644); err != nil {
		t.Fatal(err)
	}
	cmdScript := filepath.Join(dir, "cmd-headers.sh")
	if err := os.WriteFile(cmdScript, []byte("#!/bin/sh\necho '{\"X-Cmd-Token\":\"cli-cmd-token\"}'\n"), 0700); err != nil {
		t.Fatal(err)
	}

	for _, cmd := range []string{"mcp", "policy-show", "policy", "revoke"} {
		// Unpaired cert/key via flags must fail.
		if err := run([]string{cmd, "--state", dir, "--client-cert", bundle.clientCertFile}); err == nil {
			t.Fatalf("%s accepted --client-cert without --client-key", cmd)
		}
		if err := run([]string{cmd, "--state", dir, "--client-key", bundle.clientKeyFile}); err == nil {
			t.Fatalf("%s accepted --client-key without --client-cert", cmd)
		}
		// Loose header file permissions must fail.
		if err := run([]string{cmd, "--state", dir, "--auth-header-file", badHdrFile}); err == nil {
			t.Fatalf("%s accepted 0644 --auth-header-file", cmd)
		}
		// Relative auth-header-cmd must fail.
		if err := run([]string{cmd, "--state", dir, "--auth-header-cmd", "relative.sh"}); err == nil {
			t.Fatalf("%s accepted relative --auth-header-cmd", cmd)
		}
	}

	// Verify env var support for all four variables across commands.
	t.Run("env_pairing_validation", func(t *testing.T) {
		t.Setenv("COMLINK_CLIENT_CERT", bundle.clientCertFile)
		for _, cmd := range []string{"mcp", "policy-show", "policy", "revoke"} {
			if err := run([]string{cmd, "--state", dir}); err == nil {
				t.Fatalf("%s accepted COMLINK_CLIENT_CERT without COMLINK_CLIENT_KEY", cmd)
			}
		}
	})

	// End-to-end CLI policy and revoke over mTLS + custom headers + --ca.
	mother, err := circuit.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	mpub, _ := mother.Public()
	rootsPath := filepath.Join(dir, "roots.json")
	rootsData, _ := json.Marshal(map[string]string{"mother00": base64.StdEncoding.EncodeToString(mpub.Signing)})
	if err := os.WriteFile(rootsPath, rootsData, 0600); err != nil {
		t.Fatal(err)
	}

	var seenRequests int
	var mu sync.Mutex
	srv := startCmdMTLSEnrollServer(t, bundle, mother, map[string]string{
		"X-Proxy-Token": "cli-file-token",
		"X-Cmd-Token":   "cli-cmd-token",
	}, func() {
		mu.Lock()
		seenRequests++
		mu.Unlock()
	})

	id, err := circuit.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := id.Public()
	cred, err := circuit.Mint(mother, "mother00"+strings.Repeat("b", 120), pub)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(pub.Signing)
	subID := hex.EncodeToString(sum[:])

	profilePath := filepath.Join(dir, "handset.json")
	cfg := handset.Config{
		SubscriberID: subID,
		Audience:     srv.URL + "/mcp",
		Identity:     id,
		Credential:   cred,
		Roots:        map[string]string{"mother00": base64.StdEncoding.EncodeToString(mpub.Signing)},
	}
	rawCfg, _ := json.Marshal(cfg)
	if err := os.WriteFile(profilePath, rawCfg, 0600); err != nil {
		t.Fatal(err)
	}
	policyPath := filepath.Join(dir, "policy.json")
	if err := os.WriteFile(policyPath, []byte(`{"incoming":true,"allow_unknown":true,"allowed":[],"blocked":[]}`), 0600); err != nil {
		t.Fatal(err)
	}

	// Policy via CLI flags.
	if err := run([]string{
		"policy",
		"--file", profilePath,
		"--roots", rootsPath,
		"--endpoint", srv.URL + "/mcp",
		"--ca", bundle.caFile,
		"--client-cert", bundle.clientCertFile,
		"--client-key", bundle.clientKeyFile,
		"--auth-header-file", hdrFile,
		"--auth-header-cmd", cmdScript,
		"--policy", policyPath,
	}); err != nil {
		t.Fatalf("policy command over mTLS failed: %v", err)
	}

	// Policy-show via CLI flags over mTLS + custom headers.
	if err := run([]string{
		"policy-show",
		"--file", profilePath,
		"--roots", rootsPath,
		"--endpoint", srv.URL + "/mcp",
		"--ca", bundle.caFile,
		"--client-cert", bundle.clientCertFile,
		"--client-key", bundle.clientKeyFile,
		"--auth-header-file", hdrFile,
		"--auth-header-cmd", cmdScript,
	}); err != nil {
		t.Fatalf("policy-show command over mTLS failed: %v", err)
	}

	// Revoke via COMLINK_* env vars.
	t.Setenv("COMLINK_CLIENT_CERT", bundle.clientCertFile)
	t.Setenv("COMLINK_CLIENT_KEY", bundle.clientKeyFile)
	t.Setenv("COMLINK_AUTH_HEADER_FILE", hdrFile)
	t.Setenv("COMLINK_AUTH_HEADER_CMD", cmdScript)
	if err := run([]string{
		"revoke",
		"--file", profilePath,
		"--roots", rootsPath,
		"--endpoint", srv.URL + "/mcp",
		"--ca", bundle.caFile,
	}); err != nil {
		t.Fatalf("revoke command via env over mTLS failed: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if seenRequests < 3 {
		t.Fatalf("expected >=3 mTLS enrollment requests from policy+policy-show+revoke, got %d", seenRequests)
	}
}

type cmdMTLSBundle struct {
	caFile         string
	caPool         *x509.CertPool
	serverCert     tls.Certificate
	clientCertFile string
	clientKeyFile  string
}

func generateCmdMTLSBundle(t *testing.T, dir string) cmdMTLSBundle {
	t.Helper()
	now := time.Now().Add(-time.Minute)
	genKey := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	caKey := genKey()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "cmd-test-ca"},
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
	caCert, _ := x509.ParseCertificate(caDER)
	caPool := x509.NewCertPool()
	caPool.AddCert(caCert)
	caFile := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0644); err != nil {
		t.Fatal(err)
	}

	srvKey := genKey()
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    now,
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	srvKeyDER, _ := x509.MarshalECPrivateKey(srvKey)
	srvCert, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: srvKeyDER}),
	)
	if err != nil {
		t.Fatal(err)
	}

	cliKey := genKey()
	cliTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "cmd-client"},
		NotBefore:    now,
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	cliDER, err := x509.CreateCertificate(rand.Reader, cliTmpl, caCert, &cliKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	cliKeyDER, _ := x509.MarshalECPrivateKey(cliKey)
	clientCertFile := filepath.Join(dir, "client.crt")
	clientKeyFile := filepath.Join(dir, "client.key")
	if err := os.WriteFile(clientCertFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cliDER}), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(clientKeyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: cliKeyDER}), 0600); err != nil {
		t.Fatal(err)
	}
	return cmdMTLSBundle{
		caFile:         caFile,
		caPool:         caPool,
		serverCert:     srvCert,
		clientCertFile: clientCertFile,
		clientKeyFile:  clientKeyFile,
	}
}

func startCmdMTLSEnrollServer(t *testing.T, bundle cmdMTLSBundle, mother circuit.Identity, expectedHeaders map[string]string, onReq func()) *httptest.Server {
	t.Helper()
	mpub, _ := mother.Public()
	roots := map[string]string{"mother00": base64.StdEncoding.EncodeToString(mpub.Signing)}
	enrollSrv := mcp.NewServer(&mcp.Implementation{Name: "cmd-test-enroll", Version: "1"}, &mcp.ServerOptions{
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	var mu sync.Mutex
	challenges := map[string]admission.Challenge{}
	anySchema := json.RawMessage(`{"type":"object","additionalProperties":true}`)
	mcp.AddTool(enrollSrv, &mcp.Tool{Name: "identity.challenge", Description: "challenge", InputSchema: anySchema}, func(_ context.Context, _ *mcp.CallToolRequest, req admission.ChallengeRequest) (*mcp.CallToolResult, any, error) {
		now := time.Now().UTC()
		cred, err := circuit.Mint(mother, "mother00"+strings.Repeat("b", 120), req.Owner)
		if err != nil {
			return nil, nil, err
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
			SubscriberID: req.SubscriberID,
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
			ref := identity.Reference{Namespace: admission.SubjectNamespace, Authority: mpub.ID(), ID: req.SubscriberID}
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
		ch.Signature = ed25519.Sign(mother.Signing, append([]byte("github.com/WillBeebe/comlink/admission/v1/challenge\x00"), raw...))
		mu.Lock()
		challenges[ch.ID] = ch
		mu.Unlock()
		return nil, ch, nil
	})
	mcp.AddTool(enrollSrv, &mcp.Tool{Name: "identity.complete", Description: "complete", InputSchema: anySchema}, func(_ context.Context, _ *mcp.CallToolRequest, comp admission.Completion) (*mcp.CallToolResult, any, error) {
		mu.Lock()
		ch, ok := challenges[comp.ChallengeID]
		delete(challenges, comp.ChallengeID)
		mu.Unlock()
		if !ok {
			return nil, nil, errors.New("unknown challenge")
		}
		pol := admission.CallPolicy{Incoming: true, AllowUnknown: true, Allowed: []string{}, Blocked: []string{}}
		if ch.Policy != nil {
			pol = *ch.Policy
		}
		out := admission.Enrollment{
			SubscriberID: ch.SubscriberID,
			Credential:   ch.Credential,
			Policy:       pol,
			Revoked:      ch.Purpose == "revoke",
		}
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
		if ch.Purpose == "refresh" || ch.Purpose == "enroll" || ch.Purpose == "access" {
			out.AccessToken = strings.Repeat("ab", 32)
			out.ExpiresAt = time.Now().UTC().Add(admission.AccessTTL)
		}
		return nil, out, nil
	})
	h := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return enrollSrv }, &mcp.StreamableHTTPOptions{JSONResponse: true})
	mux := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || r.TLS.Version != tls.VersionTLS13 {
			http.Error(w, "mTLS TLS 1.3 required", http.StatusUnauthorized)
			return
		}
		for k, want := range expectedHeaders {
			if r.Header.Get(k) != want {
				http.Error(w, "missing proxy header", http.StatusProxyAuthRequired)
				return
			}
		}
		if r.URL.Path != "/enroll/mcp" {
			http.NotFound(w, r)
			return
		}
		onReq()
		h.ServeHTTP(w, r)
	})
	srv := httptest.NewUnstartedServer(mux)
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{bundle.serverCert},
		ClientCAs:    bundle.caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}
