package hottls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func generateTestCAAndLeaf(t *testing.T, dnsName string, validFor time.Duration) (caFile, certFile, keyFile string) {
	t.Helper()
	dir := t.TempDir()
	now := time.Now().UTC()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Comlink Test CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(48 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(validFor),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}

	caFile = filepath.Join(dir, "ca.pem")
	certFile = filepath.Join(dir, "fullchain.pem")
	keyFile = filepath.Join(dir, "privkey.pem")

	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if err := os.WriteFile(caFile, caPEM, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certFile, append(leafPEM, caPEM...), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0600); err != nil {
		t.Fatal(err)
	}
	return caFile, certFile, keyFile
}

func TestPublishValidatesSwapsAndReloads(t *testing.T) {
	caFile, certFile, keyFile := generateTestCAAndLeaf(t, "api.example.com", 30*24*time.Hour)
	stateDir := filepath.Join(t.TempDir(), "tls")

	res, err := Publish(PublishOptions{
		CertFile:     certFile,
		KeyFile:      keyFile,
		ServerName:   "api.example.com",
		StateDir:     stateDir,
		CAFile:       caFile,
		MinValidDays: 7,
	})
	if err != nil {
		t.Fatalf("Publish failed: %v", err)
	}
	if res.ServerName != "api.example.com" || len(res.LeafSHA256) != 64 {
		t.Fatalf("unexpected publish result: %+v", res)
	}

	// Reloader must load cleanly through the current symlink.
	reloader, err := New(filepath.Join(stateDir, "current", "fullchain.pem"), filepath.Join(stateDir, "current", "privkey.pem"), "api.example.com")
	if err != nil {
		t.Fatalf("Reloader.New through published symlink failed: %v", err)
	}
	if _, err := reloader.GetCertificate(nil); err != nil {
		t.Fatalf("GetCertificate failed: %v", err)
	}

	// Wrong hostname must fail without mutating current symlink.
	if _, err := Publish(PublishOptions{
		CertFile:   certFile,
		KeyFile:    keyFile,
		ServerName: "wrong.example.com",
		StateDir:   stateDir,
		CAFile:     caFile,
	}); err == nil {
		t.Fatal("Publish accepted mismatched hostname")
	}

	// Short remaining validity must fail.
	shortCA, shortCert, shortKey := generateTestCAAndLeaf(t, "api.example.com", 2*24*time.Hour)
	if _, err := Publish(PublishOptions{
		CertFile:     shortCert,
		KeyFile:      shortKey,
		ServerName:   "api.example.com",
		StateDir:     stateDir,
		CAFile:       shortCA,
		MinValidDays: 7,
	}); err == nil {
		t.Fatal("Publish accepted short-lived certificate")
	}
}
