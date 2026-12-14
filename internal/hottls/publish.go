package hottls

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"syscall"
	"time"
)

var validUnitPattern = regexp.MustCompile(`^[a-zA-Z0-9_.@-]+\.service$`)

// PublishOptions configures atomic immutable-generation TLS publication and optional SIGHUP reload.
type PublishOptions struct {
	CertFile     string
	KeyFile      string
	ServerName   string
	StateDir     string
	CAFile       string
	MinValidDays int
	ReloadPID    int
	ReloadUnit   string
	Now          func() time.Time
}

// PublishResult reports non-secret details of a published certificate generation.
type PublishResult struct {
	Generation   string `json:"generation"`
	CurrentLink  string `json:"current"`
	ServerName   string `json:"server_name"`
	LeafSHA256   string `json:"leaf_sha256"`
	NotAfter     string `json:"not_after"`
	Reloaded     bool   `json:"reloaded"`
	ReloadTarget string `json:"reload_target,omitempty"`
}

// Publish validates a certificate/key pair against ServerName, minimum validity
// window, and CA trust chain, writes an immutable generation directory under
// <StateDir>/generations/<id>, atomically swaps <StateDir>/current, and
// optionally triggers zero-drop SIGHUP reload on a PID or systemd unit.
func Publish(opts PublishOptions) (PublishResult, error) {
	if opts.CertFile == "" || opts.KeyFile == "" || opts.ServerName == "" || opts.StateDir == "" {
		return PublishResult{}, errors.New("cert, key, host, and state directory are required")
	}
	if opts.ReloadPID > 0 && opts.ReloadUnit != "" {
		return PublishResult{}, errors.New("specify at most one of reload-pid or reload-unit")
	}
	if opts.ReloadUnit != "" && !validUnitPattern.MatchString(opts.ReloadUnit) {
		return PublishResult{}, errors.New("invalid systemd unit name")
	}
	minDays := opts.MinValidDays
	if minDays <= 0 {
		minDays = 7
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn().UTC()

	certPEM, err := readPEM(opts.CertFile)
	if err != nil {
		return PublishResult{}, ErrCertificate
	}
	keyPEM, err := readPEM(opts.KeyFile)
	if err != nil {
		return PublishResult{}, ErrCertificate
	}
	defer clear(keyPEM)

	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil || len(pair.Certificate) == 0 || len(pair.Certificate) > 8 {
		return PublishResult{}, ErrCertificate
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || leaf.VerifyHostname(opts.ServerName) != nil || !validAt(leaf, now) || !serverAuth(leaf) {
		return PublishResult{}, ErrCertificate
	}
	if leaf.NotAfter.Sub(now) < time.Duration(minDays)*24*time.Hour {
		return PublishResult{}, fmt.Errorf("certificate expires within %d days", minDays)
	}

	intermediates := x509.NewCertPool()
	for _, der := range pair.Certificate[1:] {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return PublishResult{}, ErrCertificate
		}
		intermediates.AddCert(c)
	}
	var roots *x509.CertPool
	if opts.CAFile != "" {
		caPEM, err := readPEM(opts.CAFile)
		if err != nil {
			return PublishResult{}, errors.New("invalid CA file")
		}
		roots = x509.NewCertPool()
		if !roots.AppendCertsFromPEM(caPEM) {
			return PublishResult{}, errors.New("CA file contains no valid certificates")
		}
	}
	// Ensure certPEM contains only clean CERTIFICATE PEM blocks.
	rest := certPEM
	certBlocks := 0
	for {
		block, tail := pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return PublishResult{}, ErrCertificate
		}
		certBlocks++
		rest = tail
	}
	if certBlocks != len(pair.Certificate) {
		return PublishResult{}, ErrCertificate
	}

	if _, err := leaf.Verify(x509.VerifyOptions{
		DNSName:       opts.ServerName,
		Intermediates: intermediates,
		Roots:         roots,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		return PublishResult{}, fmt.Errorf("certificate chain verification failed: %w", err)
	}

	genRoot := filepath.Join(opts.StateDir, "generations")
	if err := os.MkdirAll(genRoot, 0750); err != nil {
		return PublishResult{}, err
	}
	var nonce [6]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return PublishResult{}, err
	}
	genName := fmt.Sprintf("%s-%s", now.Format("20060102T150405Z"), hex.EncodeToString(nonce[:]))
	genDir := filepath.Join(genRoot, genName)
	if err := os.Mkdir(genDir, 0750); err != nil {
		return PublishResult{}, err
	}
	committed := false
	defer func() {
		if !committed {
			_ = os.RemoveAll(genDir)
		}
	}()

	if err := writePrivateSynced(filepath.Join(genDir, "fullchain.pem"), certPEM, 0440); err != nil {
		return PublishResult{}, err
	}
	if err := writePrivateSynced(filepath.Join(genDir, "privkey.pem"), keyPEM, 0400); err != nil {
		return PublishResult{}, err
	}
	if err := syncDirectory(genDir); err != nil {
		return PublishResult{}, err
	}
	if err := syncDirectory(genRoot); err != nil {
		return PublishResult{}, err
	}

	// Atomically swap <StateDir>/current -> generations/<genName>.
	currentLink := filepath.Join(opts.StateDir, "current")
	tmpLink := filepath.Join(opts.StateDir, ".current.tmp-"+hex.EncodeToString(nonce[:]))
	targetRel := filepath.Join("generations", genName)
	if err := os.Symlink(targetRel, tmpLink); err != nil {
		return PublishResult{}, err
	}
	if err := os.Rename(tmpLink, currentLink); err != nil {
		_ = os.Remove(tmpLink)
		return PublishResult{}, err
	}
	_ = syncDirectory(opts.StateDir)
	committed = true

	leafSum := sha256.Sum256(leaf.Raw)
	res := PublishResult{
		Generation:  genDir,
		CurrentLink: currentLink,
		ServerName:  opts.ServerName,
		LeafSHA256:  hex.EncodeToString(leafSum[:]),
		NotAfter:    leaf.NotAfter.UTC().Format(time.RFC3339),
	}

	if opts.ReloadPID > 0 {
		if err := syscall.Kill(opts.ReloadPID, syscall.SIGHUP); err != nil {
			return res, fmt.Errorf("certificate published, but SIGHUP to pid %d failed: %w", opts.ReloadPID, err)
		}
		res.Reloaded = true
		res.ReloadTarget = "pid:" + strconv.Itoa(opts.ReloadPID)
	} else if opts.ReloadUnit != "" {
		cmd := exec.Command("systemctl", "kill", "-s", "HUP", "--kill-whom=main", opts.ReloadUnit)
		if out, err := cmd.CombinedOutput(); err != nil {
			return res, fmt.Errorf("certificate published, but systemctl HUP on %s failed: %v (%s)", opts.ReloadUnit, err, string(out))
		}
		res.Reloaded = true
		res.ReloadTarget = "unit:" + opts.ReloadUnit
	}

	return res, nil
}

func writePrivateSynced(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(mode); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func syncDirectory(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}
