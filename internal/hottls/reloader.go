// Package hottls reloads server certificates without replacing a listener or
// disturbing established connections. The caller owns signal handling.
package hottls

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

const maxPEMBytes = 1 << 20

// ErrCertificate deliberately contains neither filesystem paths nor PEM data.
var ErrCertificate = errors.New("TLS certificate unavailable or invalid")

// Reloader publishes complete immutable certificates. It must not be copied
// after first use. Files may be reached through an operator-managed symlink to
// an immutable generation; no application write access to that directory is
// required. Concurrent Reload calls are serialized.
type Reloader struct {
	certFile, keyFile, serverName string
	mu                            sync.Mutex
	current                       atomic.Pointer[tls.Certificate]
}

// New validates the initial certificate before it can be served. serverName is
// the configured hostname (or IP), without a scheme or port. The leaf must be
// valid for that name and for TLS server authentication. Clients still verify
// its CA chain; this helper is not a substitute for that verification.
func New(certFile, keyFile, serverName string) (*Reloader, error) {
	if certFile == "" || keyFile == "" || serverName == "" {
		return nil, ErrCertificate
	}
	r := &Reloader{certFile: certFile, keyFile: keyFile, serverName: serverName}
	if err := r.Reload(); err != nil {
		return nil, err
	}
	return r, nil
}

// Reload is suitable for the caller's SIGHUP handler. A failure leaves the last
// good certificate untouched and does not affect any established connection.
// Publish new files atomically before calling it; a partial pair is refused.
func (r *Reloader) Reload() error {
	if r == nil {
		return ErrCertificate
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	certPEM, err := readPEM(r.certFile)
	if err != nil {
		return ErrCertificate
	}
	keyPEM, err := readPEM(r.keyFile)
	if err != nil {
		return ErrCertificate
	}
	defer clear(keyPEM)
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil || len(pair.Certificate) == 0 {
		return ErrCertificate
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || leaf.VerifyHostname(r.serverName) != nil || !validAt(leaf, time.Now()) || !serverAuth(leaf) {
		return ErrCertificate
	}
	pair.Leaf = leaf
	r.current.Store(&pair)
	return nil
}

// GetCertificate is a tls.Config.GetCertificate callback. Do not mutate its
// result. It performs no disk I/O and never restarts TLS or the application.
// A failed renewal cannot make an expired certificate usable indefinitely.
func (r *Reloader) GetCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if r == nil {
		return nil, ErrCertificate
	}
	pair := r.current.Load()
	if pair == nil || !validAt(pair.Leaf, time.Now()) {
		return nil, ErrCertificate
	}
	return pair, nil
}

func validAt(leaf *x509.Certificate, now time.Time) bool {
	return leaf != nil && !now.Before(leaf.NotBefore) && now.Before(leaf.NotAfter)
}

func serverAuth(leaf *x509.Certificate) bool {
	// An absent EKU permits all usages, but an extension containing only
	// unknown usages does not. TLS 1.3 server keys must sign the handshake.
	if leaf.KeyUsage != 0 && leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return false
	}
	if len(leaf.ExtKeyUsage) == 0 && len(leaf.UnknownExtKeyUsage) == 0 {
		return true
	}
	for _, usage := range leaf.ExtKeyUsage {
		if usage == x509.ExtKeyUsageAny || usage == x509.ExtKeyUsageServerAuth {
			return true
		}
	}
	return false
}

func readPEM(path string) ([]byte, error) {
	// These are operator-owned local files. Reject accidental pipes/devices
	// before opening as well as checking the opened file below.
	st, err := os.Stat(path)
	if err != nil || !st.Mode().IsRegular() {
		return nil, ErrCertificate
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, ErrCertificate
	}
	defer f.Close()
	st, err = f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() < 1 || st.Size() > maxPEMBytes {
		return nil, ErrCertificate
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxPEMBytes+1))
	if err != nil || len(raw) > maxPEMBytes {
		clear(raw)
		return nil, ErrCertificate
	}
	return raw, nil
}
