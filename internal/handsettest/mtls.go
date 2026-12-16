package handsettest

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

	"github.com/WillBeebe/comlink/admission"
	"github.com/WillBeebe/nexum/v3/circuit"
	"github.com/WillBeebe/nexum/v3/identity"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type MTLSBundle struct {
	CAFile         string
	CAPool         *x509.CertPool
	ServerCert     tls.Certificate
	ClientCertFile string
	ClientKeyFile  string
	OtherCertFile  string
	OtherKeyFile   string
}

func GenerateMTLSBundle(t *testing.T, dir string) MTLSBundle {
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

	return MTLSBundle{
		CAFile:         caFile,
		CAPool:         caPool,
		ServerCert:     srvCert,
		ClientCertFile: clientCertFile,
		ClientKeyFile:  clientKeyFile,
		OtherCertFile:  otherCertFile,
		OtherKeyFile:   otherKeyFile,
	}
}

type MTLSServer struct {
	Server    *httptest.Server
	URL       string
	Mu        sync.Mutex
	EnrollReq int
	MCPReq    int
	SeenAuth  []string
	SeenTLS   []uint16
}

func StartMTLSProxyAndExchange(t *testing.T, bundle MTLSBundle, mother circuit.Identity, expectedHeaders map[string]string, expectedToken string) *MTLSServer {
	t.Helper()
	mpub, _ := mother.Public()
	roots := map[string]string{"mother00": base64.StdEncoding.EncodeToString(mpub.Signing)}

	st := &MTLSServer{}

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

	exch := NewMockExchange(roots)
	mcpHandler := exch.Handler()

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
			st.Mu.Lock()
			st.EnrollReq++
			st.SeenTLS = append(st.SeenTLS, r.TLS.Version)
			st.Mu.Unlock()
			enrollHandler.ServeHTTP(w, r)
		case "/mcp":
			auth := r.Header.Get("Authorization")
			if auth != "Bearer "+expectedToken {
				http.Error(w, "missing or invalid bearer token", http.StatusUnauthorized)
				return
			}
			st.Mu.Lock()
			st.MCPReq++
			st.SeenAuth = append(st.SeenAuth, auth)
			st.SeenTLS = append(st.SeenTLS, r.TLS.Version)
			st.Mu.Unlock()
			mcpHandler.ServeHTTP(w, r)
		default:
			http.NotFound(w, r)
		}
	})

	srv := httptest.NewUnstartedServer(proxyMux)
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{bundle.ServerCert},
		ClientCAs:    bundle.CAPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	st.Server = srv
	st.URL = srv.URL + "/mcp"
	return st
}
