package hottls

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

const testHost = "api.comlink.test"

type certificateFixture struct {
	ca     *x509.Certificate
	key    *ecdsa.PrivateKey
	roots  *x509.CertPool
	serial int64
}

func newFixture(t *testing.T) *certificateFixture {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "local TLS fixture"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, err = x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	return &certificateFixture{ca: ca, key: key, roots: roots, serial: 1}
}

func (f *certificateFixture) pair(t *testing.T, change func(*x509.Certificate)) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f.serial++
	now := time.Now()
	leaf := &x509.Certificate{SerialNumber: big.NewInt(f.serial), DNSNames: []string{testHost}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	if change != nil {
		change(leaf)
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, f.ca, &key.PublicKey, f.key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
}

func writePair(t *testing.T, dir string, cert, key []byte) {
	t.Helper()
	for name, raw := range map[string][]byte{"cert.pem": cert, "key.pem": key} {
		if err := os.WriteFile(filepath.Join(dir, name), raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
}

func openTLS(t *testing.T, r *Reloader, roots *x509.CertPool) *tls.Conn {
	t.Helper()
	clientWire, serverWire := net.Pipe()
	deadline := time.Now().Add(5 * time.Second)
	_ = clientWire.SetDeadline(deadline)
	_ = serverWire.SetDeadline(deadline)
	server := tls.Server(serverWire, &tls.Config{MinVersion: tls.VersionTLS13, GetCertificate: r.GetCertificate})
	client := tls.Client(clientWire, &tls.Config{MinVersion: tls.VersionTLS13, ServerName: testHost, RootCAs: roots})
	done := make(chan error, 1)
	go func() {
		if err := server.Handshake(); err != nil {
			done <- err
			return
		}
		var packet [4]byte
		for {
			if _, err := io.ReadFull(server, packet[:]); err != nil {
				done <- nil
				return
			}
			if _, err := server.Write(packet[:]); err != nil {
				done <- nil
				return
			}
		}
	}()
	t.Cleanup(func() {
		_ = clientWire.Close()
		_ = serverWire.Close()
		if err := <-done; err != nil {
			t.Errorf("TLS server handshake: %v", err)
		}
	})
	if err := client.Handshake(); err != nil {
		t.Fatal(err)
	}
	return client
}

func roundTrip(t *testing.T, c *tls.Conn) {
	t.Helper()
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	var response [4]byte
	if _, err := io.ReadFull(c, response[:]); err != nil || string(response[:]) != "ping" {
		t.Fatalf("established TLS connection lost: %v", err)
	}
}

func TestReloadPreservesEstablishedTLSAndChangesNewHandshake(t *testing.T) {
	f := newFixture(t)
	dir := t.TempDir()
	cert, key := f.pair(t, nil)
	writePair(t, dir, cert, key)
	r, err := New(filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem"), testHost)
	if err != nil {
		t.Fatal(err)
	}
	old := openTLS(t, r, f.roots)
	oldSerial := old.ConnectionState().PeerCertificates[0].SerialNumber.Int64()
	roundTrip(t, old)
	cert, key = f.pair(t, nil)
	writePair(t, dir, cert, key)
	if err := r.Reload(); err != nil {
		t.Fatal(err)
	}
	roundTrip(t, old)
	fresh := openTLS(t, r, f.roots)
	if fresh.ConnectionState().PeerCertificates[0].SerialNumber.Int64() == oldSerial {
		t.Fatal("new handshake received the old certificate")
	}
	roundTrip(t, fresh)

	// A malformed replacement cannot tear down either established connection
	// or remove the certificate used for subsequent handshakes.
	writePair(t, dir, []byte("invalid certificate"), key)
	if !errors.Is(r.Reload(), ErrCertificate) {
		t.Fatal("malformed replacement accepted")
	}
	roundTrip(t, old)
	roundTrip(t, fresh)
	afterFailure := openTLS(t, r, f.roots)
	if afterFailure.ConnectionState().PeerCertificates[0].SerialNumber.Cmp(fresh.ConnectionState().PeerCertificates[0].SerialNumber) != 0 {
		t.Fatal("failed reload replaced the last good certificate")
	}
	roundTrip(t, afterFailure)
}

func TestInvalidReplacementNeverPublishes(t *testing.T) {
	f := newFixture(t)
	dir := t.TempDir()
	goodCert, goodKey := f.pair(t, nil)
	writePair(t, dir, goodCert, goodKey)
	r, err := New(filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem"), testHost)
	if err != nil {
		t.Fatal(err)
	}
	good, _ := r.GetCertificate(nil)
	for _, tc := range []struct {
		name   string
		change func(*x509.Certificate)
	}{
		{"wrong hostname", func(c *x509.Certificate) { c.DNSNames = []string{"wrong.test"} }},
		{"expired", func(c *x509.Certificate) { c.NotAfter = time.Now().Add(-time.Second) }},
		{"not yet valid", func(c *x509.Certificate) { c.NotBefore = time.Now().Add(time.Minute) }},
		{"client auth only", func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth} }},
		{"unknown EKU only", func(c *x509.Certificate) {
			c.ExtKeyUsage = nil
			c.UnknownExtKeyUsage = []asn1.ObjectIdentifier{{1, 2, 3, 4}}
		}},
		{"cannot sign TLS13", func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageKeyEncipherment }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cert, key := f.pair(t, tc.change)
			writePair(t, dir, cert, key)
			if !errors.Is(r.Reload(), ErrCertificate) {
				t.Fatal("invalid certificate accepted")
			}
			if current, err := r.GetCertificate(nil); err != nil || current != good {
				t.Fatal("last good certificate was changed")
			}
			if initial, err := New(r.certFile, r.keyFile, testHost); err == nil || initial != nil {
				t.Fatal("invalid initial certificate accepted")
			}
		})
	}
	otherCert, _ := f.pair(t, nil)
	for _, tc := range []struct {
		name      string
		cert, key []byte
	}{
		{"mismatched key", otherCert, goodKey},
		{"corrupt key", goodCert, []byte("private fixture that must not appear in errors")},
		{"oversized PEM", bytes.Repeat([]byte("x"), maxPEMBytes+1), goodKey},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writePair(t, dir, tc.cert, tc.key)
			if err := r.Reload(); err != ErrCertificate {
				t.Fatal("file error was not sanitized")
			}
			if current, err := r.GetCertificate(nil); err != nil || current != good {
				t.Fatal("bad pair replaced last good certificate")
			}
		})
	}
	if err := os.Remove(r.certFile); err != nil {
		t.Fatal(err)
	}
	if r.Reload() != ErrCertificate {
		t.Fatal("missing certificate was accepted")
	}
}

func TestConcurrentReadersAndReloadThroughGenerationLink(t *testing.T) {
	f := newFixture(t)
	base := t.TempDir()
	for _, generation := range []string{"one", "two"} {
		dir := filepath.Join(base, generation)
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		cert, key := f.pair(t, nil)
		writePair(t, dir, cert, key)
	}
	link := filepath.Join(base, "current")
	if err := os.Symlink("one", link); err != nil {
		t.Fatal(err)
	}
	r, err := New(filepath.Join(link, "cert.pem"), filepath.Join(link, "key.pem"), testHost)
	if err != nil {
		t.Fatal(err)
	}
	var readers sync.WaitGroup
	start, stop := make(chan struct{}), make(chan struct{})
	for range 8 {
		readers.Add(1)
		go func() {
			defer readers.Done()
			<-start
			for {
				select {
				case <-stop:
					return
				default:
				}
				cert, err := r.GetCertificate(nil)
				if err != nil || cert.Leaf.SerialNumber.Int64() < 2 || cert.Leaf.SerialNumber.Int64() > 3 {
					t.Error("reader observed an invalid generation")
					return
				}
			}
		}()
	}
	// Keep readers alive for the whole publication interval; this does not
	// depend on a fixed loop being slower than filesystem operations.
	defer func() { close(stop); readers.Wait() }()
	close(start)
	for i := range 8 {
		generation := "one"
		if i%2 == 0 {
			generation = "two"
		}
		next := filepath.Join(base, "next")
		if err := os.Symlink(generation, next); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(next, link); err != nil {
			t.Fatal(err)
		}
		if err := r.Reload(); err != nil {
			t.Fatal(err)
		}
	}
}
