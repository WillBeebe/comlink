package cluster

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/WillBeebe/comlink/internal/ownership"
	"github.com/WillBeebe/nexum/v3/circuit"
)

type testCertMaterial struct {
	caPath   string
	certPath string
	keyPath  string
	spkiHex  string
}

func makeClusterPKI(t *testing.T, dir string, names ...string) map[string]testCertMaterial {
	t.Helper()
	caPub, caPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-cluster-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caPub, caPriv)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caPath := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0600); err != nil {
		t.Fatal(err)
	}
	out := make(map[string]testCertMaterial, len(names))
	for i, name := range names {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		leafTmpl := &x509.Certificate{
			SerialNumber: big.NewInt(int64(i + 2)),
			Subject:      pkix.Name{CommonName: name},
			NotBefore:    caCert.NotBefore,
			NotAfter:     caCert.NotAfter,
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
			IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		}
		leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, pub, caPriv)
		if err != nil {
			t.Fatal(err)
		}
		leafCert, err := x509.ParseCertificate(leafDER)
		if err != nil {
			t.Fatal(err)
		}
		keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
		if err != nil {
			t.Fatal(err)
		}
		certPath := filepath.Join(dir, name+".crt")
		keyPath := filepath.Join(dir, name+".key")
		if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(leafCert.RawSubjectPublicKeyInfo)
		out[name] = testCertMaterial{
			caPath:   caPath,
			certPath: certPath,
			keyPath:  keyPath,
			spkiHex:  hex.EncodeToString(sum[:]),
		}
	}
	return out
}

// Keep every listener open until all addresses have been selected. Releasing
// them one at a time lets the OS reuse a peer's TLS port for public HTTP.
func reservePorts(t *testing.T, count int) []string {
	t.Helper()
	addrs := make([]string, count)
	for i := range addrs {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		addrs[i] = ln.Addr().String()
	}
	return addrs
}

func TestLoadAndRunValidation(t *testing.T) {
	dir := t.TempDir()
	pubCfg := filepath.Join(dir, "world.json")
	if err := os.WriteFile(pubCfg, []byte(`{"role":"coordinator"}`), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(pubCfg); err == nil {
		t.Fatal("expected Load to reject non-0600 config file")
	}

	privCfg := filepath.Join(dir, "private.json")
	if err := os.WriteFile(privCfg, []byte(`{"role":"coordinator","listen":"127.0.0.1:1"}`), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(privCfg)
	if err != nil {
		t.Fatalf("Load private config: %v", err)
	}
	if cfg.Role != "coordinator" {
		t.Fatalf("role = %q", cfg.Role)
	}

	// Public non-private listen address must fail closed before opening transport.
	if err := Run(context.Background(), Config{Role: "coordinator", Listen: "8.8.8.8:7443"}); err == nil || !strings.Contains(err.Error(), "private or loopback") {
		t.Fatalf("expected private/loopback listener refusal, got: %v", err)
	}

	// Duplicate peer SPKI pins must be rejected.
	pki := makeClusterPKI(t, dir, "coord", "worker")
	dup := Config{
		Role:        "coordinator",
		Owner:       "coord",
		State:       filepath.Join(dir, "state"),
		Listen:      "127.0.0.1:0",
		Certificate: pki["coord"].certPath,
		Key:         pki["coord"].keyPath,
		CA:          pki["coord"].caPath,
		Coordinator: "coord",
		AdminSPKI:   pki["worker"].spkiHex,
		Peers: map[string]Peer{
			"coord":  {URL: "https://127.0.0.1:1", SPKI: pki["coord"].spkiHex, Role: "coordinator"},
			"worker": {URL: "https://127.0.0.1:2", SPKI: pki["coord"].spkiHex, Role: "worker"},
		},
	}
	if err := Run(context.Background(), dup); err == nil || !strings.Contains(err.Error(), "distinct") {
		t.Fatalf("expected duplicate SPKI refusal, got: %v", err)
	}

	// Coordinator AdminSPKI equal to coordinator peer SPKI must be rejected.
	sameAdmin := dup
	sameAdmin.AdminSPKI = pki["coord"].spkiHex
	sameAdmin.Peers = map[string]Peer{
		"coord":  {URL: "https://127.0.0.1:1", SPKI: pki["coord"].spkiHex, Role: "coordinator"},
		"worker": {URL: "https://127.0.0.1:2", SPKI: pki["worker"].spkiHex, Role: "worker"},
	}
	if err := Run(context.Background(), sameAdmin); err == nil || !strings.Contains(err.Error(), "separate lifecycle operator pin") {
		t.Fatalf("expected separate operator pin refusal, got: %v", err)
	}

	// Unknown role must fail closed.
	badRole := sameAdmin
	badRole.Role = "bogus"
	badRole.AdminSPKI = pki["worker"].spkiHex
	if err := Run(context.Background(), badRole); err == nil || !strings.Contains(err.Error(), "home, worker or coordinator") {
		t.Fatalf("expected invalid role refusal, got: %v", err)
	}
}

func TestHomeRoleExitsWhenLocalSwitchDies(t *testing.T) {
	root := t.TempDir()
	pki := makeClusterPKI(t, root, "coord", "home1")
	issuer, err := circuit.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	issuerRaw, err := json.Marshal(issuer)
	if err != nil {
		t.Fatal(err)
	}
	issuerFile := filepath.Join(root, "issuer.json")
	if err := os.WriteFile(issuerFile, issuerRaw, 0600); err != nil {
		t.Fatal(err)
	}
	issuerPub, err := issuer.Public()
	if err != nil {
		t.Fatal(err)
	}
	// Fake switch that signals ready and then crashes immediately after 150ms.
	fakeSwitch := filepath.Join(root, "crash-switch.sh")
	if err := os.WriteFile(fakeSwitch, []byte("#!/bin/sh\nprintf '{\"ready\":true}\\n'\nsleep 0.15\nexit 1\n"), 0700); err != nil {
		t.Fatal(err)
	}
	addrs := reservePorts(t, 3)
	coordAddr, homeAddr, publicAddr := addrs[0], addrs[1], addrs[2]
	peers := map[string]Peer{
		"coord": {URL: "https://" + coordAddr, SPKI: pki["coord"].spkiHex, Role: "coordinator"},
		"home1": {URL: "https://" + homeAddr, SPKI: pki["home1"].spkiHex, Role: "home"},
	}
	issuers := map[string]ownership.Issuer{
		"home1": {Key: issuerPub.Signing, Prefixes: []string{"clst0002"}},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err = Run(ctx, Config{
		Role:           "home",
		Owner:          "home1",
		State:          filepath.Join(root, "home-state"),
		Listen:         homeAddr,
		Certificate:    pki["home1"].certPath,
		Key:            pki["home1"].keyPath,
		CA:             pki["home1"].caPath,
		Peers:          peers,
		Issuers:        issuers,
		Coordinator:    "coord",
		Switch:         fakeSwitch,
		Codec:          "unused",
		IssuerFile:     issuerFile,
		Prefix:         "clst0002",
		Audience:       "http://" + publicAddr + "/mcp",
		PublicListen:   publicAddr,
		Initialize:     true,
		MaxSubscribers: 16,
	})
	if err == nil || !strings.Contains(err.Error(), "switch runtime unavailable") {
		t.Fatalf("expected home role to exit promptly when its switch dies, got: %v", err)
	}
}

func TestClusterTopologyJoinStatsDrainAndShutdown(t *testing.T) {
	switchPath := os.Getenv("COMLINK_TEST_SWITCH")
	codecPath := os.Getenv("COMLINK_TEST_CODEC")
	if switchPath == "" || codecPath == "" {
		t.Skip("set COMLINK_TEST_SWITCH and COMLINK_TEST_CODEC to run real-BEAM cluster integration")
	}

	root := t.TempDir()
	pki := makeClusterPKI(t, root, "coord", "worker1", "worker2", "home1", "admin")

	issuer, err := circuit.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	issuerRaw, err := json.Marshal(issuer)
	if err != nil {
		t.Fatal(err)
	}
	issuerFile := filepath.Join(root, "issuer.json")
	if err := os.WriteFile(issuerFile, issuerRaw, 0600); err != nil {
		t.Fatal(err)
	}
	issuerPub, err := issuer.Public()
	if err != nil {
		t.Fatal(err)
	}

	addrs := reservePorts(t, 5)
	coordAddr, worker1Addr, worker2Addr, homeAddr, publicAddr := addrs[0], addrs[1], addrs[2], addrs[3], addrs[4]

	peers := map[string]Peer{
		"coord":   {URL: "https://" + coordAddr, SPKI: pki["coord"].spkiHex, Role: "coordinator"},
		"worker1": {URL: "https://" + worker1Addr, SPKI: pki["worker1"].spkiHex, Role: "worker"},
		"worker2": {URL: "https://" + worker2Addr, SPKI: pki["worker2"].spkiHex, Role: "worker"},
		"home1":   {URL: "https://" + homeAddr, SPKI: pki["home1"].spkiHex, Role: "home"},
	}
	issuers := map[string]ownership.Issuer{
		"home1": {Key: issuerPub.Signing, Prefixes: []string{"clst0001"}},
	}

	coordCfg := Config{
		Role:        "coordinator",
		Owner:       "coord",
		State:       filepath.Join(root, "coord-state"),
		Listen:      coordAddr,
		Certificate: pki["coord"].certPath,
		Key:         pki["coord"].keyPath,
		CA:          pki["coord"].caPath,
		Peers:       peers,
		Issuers:     issuers,
		Coordinator: "coord",
		AdminSPKI:   pki["admin"].spkiHex,
	}
	worker1Cfg := Config{
		Role:        "worker",
		Owner:       "worker1",
		State:       filepath.Join(root, "worker1-state"),
		Listen:      worker1Addr,
		Certificate: pki["worker1"].certPath,
		Key:         pki["worker1"].keyPath,
		CA:          pki["worker1"].caPath,
		Peers:       peers,
		Issuers:     issuers,
		Coordinator: "coord",
		Switch:      switchPath,
		Codec:       codecPath,
	}
	worker2Cfg := Config{
		Role:        "worker",
		Owner:       "worker2",
		State:       filepath.Join(root, "worker2-state"),
		Listen:      worker2Addr,
		Certificate: pki["worker2"].certPath,
		Key:         pki["worker2"].keyPath,
		CA:          pki["worker2"].caPath,
		Peers:       peers,
		Issuers:     issuers,
		Coordinator: "coord",
		Switch:      switchPath,
		Codec:       codecPath,
	}
	homeCfg := Config{
		Role:           "home",
		Owner:          "home1",
		State:          filepath.Join(root, "home-state"),
		Listen:         homeAddr,
		Certificate:    pki["home1"].certPath,
		Key:            pki["home1"].keyPath,
		CA:             pki["home1"].caPath,
		Peers:          peers,
		Issuers:        issuers,
		Coordinator:    "coord",
		Switch:         switchPath,
		Codec:          codecPath,
		IssuerFile:     issuerFile,
		Prefix:         "clst0001",
		Audience:       "http://" + publicAddr + "/mcp",
		PublicListen:   publicAddr,
		Initialize:     true,
		MaxSubscribers: 64,
	}
	adminCfg := Config{
		Certificate: pki["admin"].certPath,
		Key:         pki["admin"].keyPath,
		CA:          pki["admin"].caPath,
		Peers:       map[string]Peer{"coord": peers["coord"]},
		Coordinator: "coord",
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	nodes := []Config{coordCfg, worker1Cfg, worker2Cfg, homeCfg}
	errs := make(chan error, len(nodes))
	for _, cfg := range nodes {
		cfg := cfg
		go func() { errs <- Run(ctx, cfg) }()
	}

	// Wait until coordinator + both workers + home accept mTLS joins over real wiring.
	deadline := time.Now().Add(15 * time.Second)
	for _, worker := range []string{"worker1", "worker2"} {
		var joinErr error
		for time.Now().Before(deadline) {
			opCtx, opCancel := context.WithTimeout(ctx, 2*time.Second)
			joinErr = Operate(opCtx, adminCfg, "join", worker)
			opCancel()
			if joinErr == nil {
				break
			}
			select {
			case runErr := <-errs:
				t.Fatalf("cluster node exited prematurely before %s join: %v", worker, runErr)
			case <-time.After(150 * time.Millisecond):
			}
		}
		if joinErr != nil {
			t.Fatalf("%s join failed: %v", worker, joinErr)
		}
	}

	// Verify home public HTTP endpoint serves /stats with expected schema.
	httpClient := &http.Client{Timeout: 3 * time.Second}
	var statsResp *http.Response
	for time.Now().Before(deadline) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+publicAddr+"/stats", nil)
		if err != nil {
			t.Fatal(err)
		}
		statsResp, err = httpClient.Do(req)
		if err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if statsResp == nil {
		t.Fatal("home /stats endpoint did not become reachable")
	}
	defer statsResp.Body.Close()
	if statsResp.StatusCode != http.StatusOK {
		t.Fatalf("/stats status = %d, want 200", statsResp.StatusCode)
	}
	var stats map[string]any
	if err := json.NewDecoder(statsResp.Body).Decode(&stats); err != nil {
		t.Fatalf("decode /stats: %v", err)
	}
	if stats["completeness"] != "lower_bound" || stats["numbers_registered"] != "0" {
		t.Fatalf("unexpected /stats payload: %#v", stats)
	}

	// Negative control: non-admin peer cannot invoke /owner/fleet.
	nonAdminCfg := adminCfg
	nonAdminCfg.Certificate = pki["home1"].certPath
	nonAdminCfg.Key = pki["home1"].keyPath
	opCtx, opCancel := context.WithTimeout(ctx, 3*time.Second)
	err = Operate(opCtx, nonAdminCfg, "drain", "worker1")
	opCancel()
	if err == nil {
		t.Fatal("expected non-admin peer fleet drain to be rejected")
	}

	// Drain worker1 cleanly while worker2 remains active.
	opCtx, opCancel = context.WithTimeout(ctx, 5*time.Second)
	err = Operate(opCtx, adminCfg, "drain", "worker1")
	opCancel()
	if err != nil {
		t.Fatalf("worker1 drain failed: %v", err)
	}

	// Negative control: draining the last active worker must fail closed.
	opCtx, opCancel = context.WithTimeout(ctx, 5*time.Second)
	err = Operate(opCtx, adminCfg, "drain", "worker2")
	opCancel()
	if err == nil {
		t.Fatal("expected draining last active worker to fail closed")
	}

	// Cancel context and verify all four nodes shut down cleanly.
	cancel()
	for i := 0; i < len(nodes); i++ {
		select {
		case runErr := <-errs:
			if runErr != nil && !errors.Is(runErr, context.Canceled) {
				t.Fatalf("node %d shutdown error: %v", i, runErr)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("node %d did not exit after context cancellation", i)
		}
	}
}
