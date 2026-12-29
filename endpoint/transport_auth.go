package endpoint

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	maxAuthHeaderBytes     = 16 * 1024
	maxClientCertFileBytes = 1024 * 1024
	authHeaderCmdTimeout   = 5 * time.Second
	maxAuthCmdCacheTTL     = 60 * time.Second
)

// TransportAuth configures optional client-side reverse-proxy authentication:
// mTLS client certificates, custom HTTP request headers sourced from a private
// JSON file or bounded local executable hook, and an optional canonical HTTPS
// /mcp admission audience when dialing through a loopback reverse proxy.
type TransportAuth struct {
	ClientCert     string
	ClientKey      string
	AuthHeaderCmd  string
	AuthHeaderFile string
	Audience       string
}

// Enabled reports whether any proxy authentication or audience field is configured.
func (a TransportAuth) Enabled() bool {
	return a.ClientCert != "" || a.ClientKey != "" || a.AuthHeaderCmd != "" || a.AuthHeaderFile != "" || a.Audience != ""
}

func (a TransportAuth) hasTLSClientCert() bool {
	return a.ClientCert != "" || a.ClientKey != ""
}

func (a TransportAuth) hasHeaderHooks() bool {
	return a.AuthHeaderCmd != "" || a.AuthHeaderFile != ""
}

// Validate checks pairing, file ownership/permissions, non-symlink constraints,
// header file syntax/safety, and executable path validity without running
// external commands.
func (a TransportAuth) Validate() error {
	if !a.Enabled() {
		return nil
	}
	if (a.ClientCert == "") != (a.ClientKey == "") {
		return errors.New("client-cert and client-key must both be set or both empty")
	}
	if a.ClientCert != "" {
		if _, err := loadClientCertificate(a.ClientCert, a.ClientKey); err != nil {
			return err
		}
	}
	if a.AuthHeaderFile != "" {
		if _, _, err := loadAuthHeaderFile(a.AuthHeaderFile); err != nil {
			return err
		}
	}
	if a.AuthHeaderCmd != "" {
		if err := validateAuthHeaderCmd(a.AuthHeaderCmd); err != nil {
			return err
		}
	}
	if a.Audience != "" {
		if err := validateHTTPSAudience(a.Audience); err != nil {
			return err
		}
	}
	return nil
}

func validateHTTPSAudience(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "/mcp" {
		return errors.New("audience must be a canonical HTTPS /mcp URL")
	}
	return nil
}

// ResolveAudience returns the admission audience for endpoint. When Audience is
// unset it returns endpoint unchanged. When Audience differs from endpoint,
// endpoint must target a loopback address so a client cannot silently bind
// credentials for one remote authority while dialing a different remote host.
func (a TransportAuth) ResolveAudience(endpoint string) (string, error) {
	if a.Audience == "" {
		return endpoint, nil
	}
	if err := validateHTTPSAudience(a.Audience); err != nil {
		return "", err
	}
	if a.Audience == endpoint {
		return a.Audience, nil
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "/mcp" {
		return "", errors.New("HTTPS /mcp resource required")
	}
	ip := net.ParseIP(u.Hostname())
	if (u.Scheme != "http" && u.Scheme != "https") || ip == nil || !ip.IsLoopback() {
		return "", errors.New("audience override differing from endpoint requires a loopback proxy endpoint")
	}
	return a.Audience, nil
}

func (a TransportAuth) applyTLS(tlsCfg *tls.Config) error {
	if tlsCfg == nil {
		return errors.New("TLS config required")
	}
	if tlsCfg.MinVersion < tls.VersionTLS13 {
		tlsCfg.MinVersion = tls.VersionTLS13
	}
	if !a.hasTLSClientCert() {
		return nil
	}
	if (a.ClientCert == "") != (a.ClientKey == "") {
		return errors.New("client-cert and client-key must both be set or both empty")
	}
	cert, err := loadClientCertificate(a.ClientCert, a.ClientKey)
	if err != nil {
		return err
	}
	tlsCfg.Certificates = []tls.Certificate{cert}
	return nil
}

func (a TransportAuth) newHeaderProvider() (*authHeaderProvider, error) {
	if !a.hasHeaderHooks() {
		return nil, nil
	}
	if a.AuthHeaderFile != "" {
		if _, _, err := loadAuthHeaderFile(a.AuthHeaderFile); err != nil {
			return nil, err
		}
	}
	if a.AuthHeaderCmd != "" {
		if err := validateAuthHeaderCmd(a.AuthHeaderCmd); err != nil {
			return nil, err
		}
	}
	return &authHeaderProvider{
		authHeaderFile: a.AuthHeaderFile,
		authHeaderCmd:  a.AuthHeaderCmd,
		now:            time.Now,
		execCmd:        runAuthHeaderCmd,
	}, nil
}

func (a TransportAuth) wrapRoundTripper(base http.RoundTripper) (http.RoundTripper, error) {
	if base == nil {
		return nil, errors.New("base transport required")
	}
	provider, err := a.newHeaderProvider()
	if err != nil {
		return nil, err
	}
	if provider == nil {
		return base, nil
	}
	return &proxyAuthTransport{base: base, provider: provider}, nil
}

func readRegularFileNoFollow(path string, maxBytes int64, requirePrivate bool, label string) ([]byte, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", label, err)
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s must be a regular non-symlink file", label)
	}
	if requirePrivate && st.Mode().Perm()&0077 != 0 {
		return nil, fmt.Errorf("%s must have private permissions (0600)", label)
	}
	if st.Size() > maxBytes {
		return nil, fmt.Errorf("%s exceeds %d byte limit", label, maxBytes)
	}
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, fmt.Errorf("%s open failed: %w", label, err)
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()

	fst, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("%s stat failed: %w", label, err)
	}
	if !fst.Mode().IsRegular() || !os.SameFile(st, fst) {
		return nil, fmt.Errorf("%s must be a regular non-symlink file", label)
	}
	if requirePrivate && fst.Mode().Perm()&0077 != 0 {
		return nil, fmt.Errorf("%s must have private permissions (0600)", label)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%s read failed: %w", label, err)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%s exceeds %d byte limit", label, maxBytes)
	}
	return data, nil
}

func loadClientCertificate(certPath, keyPath string) (tls.Certificate, error) {
	certPEM, err := readRegularFileNoFollow(certPath, maxClientCertFileBytes, false, "client-cert")
	if err != nil {
		return tls.Certificate{}, err
	}
	keyPEM, err := readRegularFileNoFollow(keyPath, maxClientCertFileBytes, true, "client-key")
	if err != nil {
		return tls.Certificate{}, err
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	clear(keyPEM)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("invalid client certificate or key: %w", err)
	}
	if len(cert.Certificate) > 0 {
		cert.Leaf, _ = x509.ParseCertificate(cert.Certificate[0])
	}
	return cert, nil
}

func loadAuthHeaderFile(path string) (map[string]string, time.Duration, error) {
	raw, err := readRegularFileNoFollow(path, maxAuthHeaderBytes, true, "auth-header-file")
	if err != nil {
		return nil, 0, err
	}
	headers, ttl, err := parseAuthHeaderPayload(raw)
	clear(raw)
	if err != nil {
		return nil, 0, fmt.Errorf("auth-header-file: %w", err)
	}
	return headers, ttl, nil
}

func validateAuthHeaderCmd(path string) error {
	if !filepath.IsAbs(path) {
		return errors.New("auth-header-cmd must be an absolute executable path")
	}
	st, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("auth-header-cmd: %w", err)
	}
	if !st.Mode().IsRegular() {
		return errors.New("auth-header-cmd must be a regular executable file")
	}
	if st.Mode().Perm()&0111 == 0 {
		return errors.New("auth-header-cmd must be executable")
	}
	return nil
}

func runAuthHeaderCmd(ctx context.Context, path string) ([]byte, error) {
	if err := validateAuthHeaderCmd(path); err != nil {
		return nil, err
	}
	runCtx, cancel := context.WithTimeout(ctx, authHeaderCmdTimeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, path)
	cmd.WaitDelay = 500 * time.Millisecond
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("auth-header-cmd pipe: %w", err)
	}
	var stderr limitedBuffer
	stderr.limit = 1024
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("auth-header-cmd start: %w", err)
	}

	out, readErr := io.ReadAll(io.LimitReader(stdout, maxAuthHeaderBytes+1))
	if int64(len(out)) > maxAuthHeaderBytes {
		cancel()
		_ = cmd.Wait()
		clear(out)
		return nil, fmt.Errorf("auth-header-cmd stdout exceeds %d byte limit", maxAuthHeaderBytes)
	}
	waitErr := cmd.Wait()
	if readErr != nil {
		clear(out)
		return nil, fmt.Errorf("auth-header-cmd read: %w", readErr)
	}
	if waitErr != nil {
		clear(out)
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			return nil, errors.New("auth-header-cmd timed out")
		}
		if msg := strings.TrimSpace(stderr.String()); msg != "" {
			return nil, fmt.Errorf("auth-header-cmd failed: %w (%s)", waitErr, msg)
		}
		return nil, fmt.Errorf("auth-header-cmd failed: %w", waitErr)
	}
	return out, nil
}

type limitedBuffer struct {
	buf   bytes.Buffer
	limit int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	rem := b.limit - b.buf.Len()
	if rem > 0 {
		if len(p) > rem {
			b.buf.Write(p[:rem])
		} else {
			b.buf.Write(p)
		}
	}
	return len(p), nil
}

func (b *limitedBuffer) String() string {
	return b.buf.String()
}

func parseAuthHeaderPayload(raw []byte) (map[string]string, time.Duration, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, 0, errors.New("empty JSON payload")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	var top map[string]json.RawMessage
	if err := dec.Decode(&top); err != nil {
		return nil, 0, fmt.Errorf("invalid JSON: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, 0, errors.New("unexpected trailing data in JSON payload")
	}
	if top == nil {
		return nil, 0, errors.New("JSON payload must be an object")
	}

	var rawMap map[string]string
	var ttl time.Duration

	if hdrRaw, hasHeaders := top["headers"]; hasHeaders && !isJSONStringToken(hdrRaw) {
		for k := range top {
			if k != "headers" && k != "ttl_seconds" {
				return nil, 0, fmt.Errorf("unsupported envelope field %q", k)
			}
		}
		if !isJSONObjectToken(hdrRaw) {
			return nil, 0, errors.New("headers field must be a JSON object")
		}
		var err error
		rawMap, err = decodeStringObject(hdrRaw)
		if err != nil {
			return nil, 0, fmt.Errorf("headers field: %w", err)
		}
		if ttlRaw, hasTTL := top["ttl_seconds"]; hasTTL {
			ttl, err = parseTTLSeconds(ttlRaw)
			if err != nil {
				return nil, 0, err
			}
		}
	} else {
		var err error
		rawMap, err = decodeStringObjectMap(top)
		if err != nil {
			return nil, 0, err
		}
	}

	normalized, err := validateAndNormalizeHeaders(rawMap)
	if err != nil {
		return nil, 0, err
	}
	return normalized, ttl, nil
}

func isJSONStringToken(raw json.RawMessage) bool {
	s := bytes.TrimSpace(raw)
	return len(s) > 0 && s[0] == '"'
}

func isJSONObjectToken(raw json.RawMessage) bool {
	s := bytes.TrimSpace(raw)
	return len(s) > 0 && s[0] == '{'
}

func decodeStringObject(raw json.RawMessage) (map[string]string, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil || fields == nil {
		return nil, errors.New("must be a JSON object")
	}
	return decodeStringObjectMap(fields)
}

func decodeStringObjectMap(fields map[string]json.RawMessage) (map[string]string, error) {
	out := make(map[string]string, len(fields))
	for k, v := range fields {
		if !isJSONStringToken(v) {
			return nil, fmt.Errorf("header %q value must be a JSON string", k)
		}
		var str string
		if err := json.Unmarshal(v, &str); err != nil {
			return nil, fmt.Errorf("header %q invalid string value: %w", k, err)
		}
		out[k] = str
	}
	return out, nil
}

func parseTTLSeconds(raw json.RawMessage) (time.Duration, error) {
	s := bytes.TrimSpace(raw)
	if len(s) == 0 || s[0] == '"' || s[0] == 'n' || s[0] == 't' || s[0] == 'f' || s[0] == '{' || s[0] == '[' {
		return 0, errors.New("ttl_seconds must be a non-negative number")
	}
	var sec float64
	if err := json.Unmarshal(s, &sec); err != nil || math.IsNaN(sec) || math.IsInf(sec, 0) || sec < 0 {
		return 0, errors.New("ttl_seconds must be a non-negative finite number")
	}
	if sec == 0 {
		return 0, nil
	}
	maxSec := float64(maxAuthCmdCacheTTL) / float64(time.Second)
	if sec >= maxSec {
		return maxAuthCmdCacheTTL, nil
	}
	d := time.Duration(sec * float64(time.Second))
	if d > maxAuthCmdCacheTTL {
		return maxAuthCmdCacheTTL, nil
	}
	return d, nil
}

func validateAndNormalizeHeaders(raw map[string]string) (map[string]string, error) {
	out := make(map[string]string, len(raw))
	for k, v := range raw {
		if !validHeaderName(k) {
			return nil, fmt.Errorf("invalid header name %q", k)
		}
		canon := http.CanonicalHeaderKey(k)
		if isProtectedHeader(canon) {
			return nil, fmt.Errorf("protected header %q cannot be overridden", canon)
		}
		if _, dup := out[canon]; dup {
			return nil, fmt.Errorf("duplicate header %q", canon)
		}
		if !validHeaderValue(v) {
			return nil, fmt.Errorf("invalid header value for %q", canon)
		}
		out[canon] = v
	}
	return out, nil
}

func isProtectedHeader(canon string) bool {
	switch http.CanonicalHeaderKey(canon) {
	case "Authorization", "Host", "Content-Length", "Transfer-Encoding", "Connection", "Upgrade":
		return true
	default:
		return false
	}
}

func validHeaderName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		if !isTokenChar(name[i]) {
			return false
		}
	}
	return true
}

func isTokenChar(b byte) bool {
	if (b >= '0' && b <= '9') || (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') {
		return true
	}
	switch b {
	case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
		return true
	default:
		return false
	}
}

func validHeaderValue(val string) bool {
	if strings.TrimSpace(val) == "" {
		return false
	}
	if val[0] == ' ' || val[0] == '\t' || val[len(val)-1] == ' ' || val[len(val)-1] == '\t' {
		return false
	}
	for i := 0; i < len(val); i++ {
		b := val[i]
		if b == '\r' || b == '\n' || b == 0 || (b < 0x20 && b != '\t') || b == 0x7f {
			return false
		}
	}
	return true
}

type authHeaderProvider struct {
	authHeaderFile string
	authHeaderCmd  string
	now            func() time.Time
	execCmd        func(context.Context, string) ([]byte, error)

	mu          sync.Mutex
	cachedCmd   map[string]string
	cachedUntil time.Time
}

func (p *authHeaderProvider) resolve(ctx context.Context) (map[string]string, error) {
	merged := make(map[string]string)
	if p.authHeaderFile != "" {
		fileHeaders, _, err := loadAuthHeaderFile(p.authHeaderFile)
		if err != nil {
			return nil, err
		}
		for k, v := range fileHeaders {
			merged[k] = v
		}
	}
	if p.authHeaderCmd != "" {
		cmdHeaders, err := p.resolveCmd(ctx)
		if err != nil {
			return nil, err
		}
		for k, v := range cmdHeaders {
			merged[k] = v
		}
	}
	return merged, nil
}

func (p *authHeaderProvider) resolveCmd(ctx context.Context) (map[string]string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	nowFn := p.now
	if nowFn == nil {
		nowFn = time.Now
	}
	if p.cachedCmd != nil && nowFn().Before(p.cachedUntil) {
		return cloneStringMap(p.cachedCmd), nil
	}

	execFn := p.execCmd
	if execFn == nil {
		execFn = runAuthHeaderCmd
	}
	out, err := execFn(ctx, p.authHeaderCmd)
	if err != nil {
		p.cachedCmd = nil
		p.cachedUntil = time.Time{}
		return nil, err
	}
	headers, ttl, err := parseAuthHeaderPayload(out)
	clear(out)
	if err != nil {
		p.cachedCmd = nil
		p.cachedUntil = time.Time{}
		return nil, fmt.Errorf("auth-header-cmd output: %w", err)
	}
	if ttl > 0 {
		p.cachedCmd = cloneStringMap(headers)
		p.cachedUntil = nowFn().Add(ttl)
	} else {
		p.cachedCmd = nil
		p.cachedUntil = time.Time{}
	}
	return headers, nil
}

func cloneStringMap(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func applyCustomAuthHeaders(r *http.Request, headers map[string]string) error {
	for k, v := range headers {
		if !validHeaderName(k) {
			return fmt.Errorf("invalid header name %q", k)
		}
		canon := http.CanonicalHeaderKey(k)
		if isProtectedHeader(canon) {
			return fmt.Errorf("protected header %q cannot be overridden", canon)
		}
		if !validHeaderValue(v) {
			return fmt.Errorf("invalid header value for %q", canon)
		}
	}
	for k, v := range headers {
		canon := http.CanonicalHeaderKey(k)
		if isProtectedHeader(canon) {
			continue
		}
		r.Header.Set(canon, v)
	}
	return nil
}

type proxyAuthTransport struct {
	base     http.RoundTripper
	provider *authHeaderProvider
}

func (t *proxyAuthTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if t.provider == nil {
		return t.base.RoundTrip(r)
	}
	headers, err := t.provider.resolve(r.Context())
	if err != nil {
		if r.Body != nil {
			_ = r.Body.Close()
		}
		return nil, err
	}
	clone := r.Clone(r.Context())
	clone.Header = r.Header.Clone()
	if err := applyCustomAuthHeaders(clone, headers); err != nil {
		if r.Body != nil {
			_ = r.Body.Close()
		}
		return nil, err
	}
	return t.base.RoundTrip(clone)
}
