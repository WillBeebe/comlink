package handset

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/WillBeebe/comlink/internal/admission"
	"github.com/WillBeebe/nexum/v3/circuit"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// PublicProfile creates endpoint keys before the first network operation. A
// failed enrollment can be retried with the same keys and assigned number.
func PublicProfile(path, rootsFile, audience string) (Config, error) {
	rootsRaw, err := os.ReadFile(rootsFile)
	var roots map[string]string
	if err != nil || len(rootsRaw) > 65536 || json.Unmarshal(rootsRaw, &roots) != nil || len(roots) == 0 {
		return Config{}, newHandsetError(CodeInvalidConfig, false, 0, "config", "pinned public roots required", err)
	}
	var cfg Config
	st, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		cfg.Identity, err = circuit.NewIdentity()
		if err != nil {
			return cfg, err
		}
		cfg.Roots = roots
		cfg.Audience = audience
		if err = os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			return cfg, err
		}
		raw, _ := json.Marshal(cfg)
		f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			return cfg, e
		}
		_, err = f.Write(raw)
		if err == nil {
			err = f.Sync()
		}
		e = f.Close()
		if err == nil {
			err = e
		}
		if err == nil {
			err = syncDirectory(filepath.Dir(path))
		}
		return cfg, err
	}
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Size() > 65536 {
		return cfg, newHandsetError(CodeInvalidConfig, false, 0, "config", "private public-enrollment profile required", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(raw, &cfg) != nil {
		return cfg, newHandsetError(CodeInvalidConfig, false, 0, "config", "invalid enrollment profile", err)
	}
	if _, err = cfg.Identity.Public(); err != nil || cfg.Audience != audience || !equal(cfg.Roots, roots) {
		return cfg, newHandsetError(CodeInvalidConfig, false, 0, "config", "profile authority differs from configured resource", err)
	}
	return cfg, nil
}
func saveProfile(path string, cfg Config) error {
	raw, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".comlink-profile-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = f.Chmod(0600); err == nil {
		_, err = f.Write(raw)
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return err
	}
	return syncDirectory(filepath.Dir(path))
}
func syncDirectory(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func equal(a, b any) bool { x, _ := json.Marshal(a); y, _ := json.Marshal(b); return bytes.Equal(x, y) }
func canonicalPolicy(p admission.CallPolicy) admission.CallPolicy {
	p.Allowed = append([]string{}, p.Allowed...)
	p.Blocked = append([]string{}, p.Blocked...)
	sort.Strings(p.Allowed)
	sort.Strings(p.Blocked)
	return p
}

// EnrollmentOperation returns a short-lived token only to the calling endpoint
// process. It does not write tokens or issuer keys to the profile or stdout.
func EnrollmentOperation(ctx context.Context, cfg Config, endpoint, ca, purpose, subscriber string, policy *admission.CallPolicy, expectedNumber ...string) (admission.Enrollment, error) {
	return EnrollmentOperationWithAuth(ctx, cfg, endpoint, ca, purpose, subscriber, policy, TransportAuth{}, expectedNumber...)
}

// EnrollmentOperationWithAuth returns a short-lived token only to the calling
// endpoint process using optional reverse-proxy transport authentication.
func EnrollmentOperationWithAuth(ctx context.Context, cfg Config, endpoint, ca, purpose, subscriber string, policy *admission.CallPolicy, auth TransportAuth, expectedNumber ...string) (admission.Enrollment, error) {
	if err := auth.Validate(); err != nil {
		return admission.Enrollment{}, err
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "/mcp" || (u.Scheme != "https" && (u.Scheme != "http" || !net.ParseIP(u.Hostname()).IsLoopback())) {
		return admission.Enrollment{}, newHandsetError(CodeInvalidConfig, false, 0, "config", "HTTPS /mcp resource required", err)
	}
	audience, err := auth.ResolveAudience(endpoint)
	if err != nil {
		return admission.Enrollment{}, newHandsetError(CodeInvalidConfig, false, 0, "config", err.Error(), err)
	}
	u.Path = "/enroll/mcp"
	transport := http.DefaultTransport.(*http.Transport).Clone()
	defer transport.CloseIdleConnections()
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS13}
	if ca != "" {
		raw, e := os.ReadFile(ca)
		if e != nil {
			return admission.Enrollment{}, e
		}
		roots, e := x509.SystemCertPool()
		if e != nil {
			roots = x509.NewCertPool()
		}
		if !roots.AppendCertsFromPEM(raw) {
			return admission.Enrollment{}, newHandsetError(CodeInvalidConfig, false, 0, "config", "invalid CA", nil)
		}
		transport.TLSClientConfig.RootCAs = roots
	}
	if err := auth.applyTLS(transport.TLSClientConfig); err != nil {
		return admission.Enrollment{}, err
	}
	rt, err := auth.wrapRoundTripper(transport)
	if err != nil {
		return admission.Enrollment{}, err
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "comlink-enrollment-client", Version: "1.0.0"}, &mcp.ClientOptions{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	var lastStatus atomic.Int32
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: u.String(), HTTPClient: &http.Client{Transport: statusTransport{base: rt, status: &lastStatus}, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirect refused") }}}, nil)
	if err != nil {
		return admission.Enrollment{}, classifyHTTPOrNet(int(lastStatus.Load()), err, "enroll", "enrollment connection failed")
	}
	defer session.Close()
	call := func(name string, in, out any) error {
		lastStatus.Store(0)
		r, e := session.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: in})
		if e != nil {
			return classifyHTTPOrNet(int(lastStatus.Load()), e, "enroll", "")
		}
		if r.IsError {
			st := int(lastStatus.Load())
			txt := firstToolText(r)
			lower := strings.ToLower(txt)
			if st == http.StatusTooManyRequests || st == http.StatusBadGateway || st == http.StatusServiceUnavailable || st == http.StatusGatewayTimeout {
				return classifyHTTPOrNet(st, admission.ErrDenied, "enroll", "")
			}
			if strings.Contains(lower, "revok") {
				return newHandsetError(CodeRevoked, false, st, "enroll", admission.ErrDenied.Error(), admission.ErrDenied)
			}
			if st == http.StatusForbidden {
				return newHandsetError(CodeForbidden, false, st, "enroll", admission.ErrDenied.Error(), admission.ErrDenied)
			}
			return newHandsetError(CodeUnauthorized, false, st, "enroll", admission.ErrDenied.Error(), admission.ErrDenied)
		}
		raw, e := json.Marshal(r.StructuredContent)
		if e != nil || len(raw) > 65536 || json.Unmarshal(raw, out) != nil {
			return admission.ErrDenied
		}
		return nil
	}
	if policy != nil {
		p := canonicalPolicy(*policy)
		policy = &p
	}
	request, err := admission.Request(cfg.Identity, purpose, subscriber, audience, policy, time.Now())
	if err != nil {
		return admission.Enrollment{}, err
	}
	var challenge admission.Challenge
	if err = call("identity.challenge", request, &challenge); err != nil {
		return admission.Enrollment{}, err
	}
	if challenge.Purpose != purpose || (subscriber != "" && challenge.SubscriberID != subscriber) || !equal(challenge.Policy, policy) {
		return admission.Enrollment{}, admission.ErrDenied
	}
	if cfg.Credential.Number != "" && purpose != "suspend" && !equal(challenge.Credential, cfg.Credential) {
		return admission.Enrollment{}, admission.ErrDenied
	}
	if len(expectedNumber) > 0 && challenge.Credential.Number != expectedNumber[0] {
		return admission.Enrollment{}, errors.New("authority did not assign the expected reserved number")
	}
	proof, err := admission.Approve(cfg.Identity, challenge, audience, cfg.Roots, time.Now())
	if err != nil {
		return admission.Enrollment{}, err
	}
	var result admission.Enrollment
	if err = call("identity.complete", proof, &result); err != nil {
		return result, err
	}
	if result.SubscriberID != challenge.SubscriberID || !equal(result.Credential, challenge.Credential) || !result.Policy.Valid() {
		return admission.Enrollment{}, admission.ErrDenied
	}
	if challenge.Binding != nil {
		signed, e := challenge.Binding.WithSignature(challenge.Owner.ID(), proof.BindingSignature)
		if e != nil {
			return admission.Enrollment{}, admission.ErrDenied
		}
		expected, e := signed.VerifiedActive()
		if e != nil || !equal(expected, result.Binding) || result.Revoked {
			return admission.Enrollment{}, admission.ErrDenied
		}
	}
	if policy != nil && !equal(result.Policy, *policy) {
		return admission.Enrollment{}, admission.ErrDenied
	}
	if purpose == "revoke" || purpose == "suspend" {
		if !result.Revoked || result.AccessToken != "" {
			return admission.Enrollment{}, admission.ErrDenied
		}
	} else if purpose == "enroll" || purpose == "access" || purpose == "refresh" {
		token, e := hex.DecodeString(result.AccessToken)
		if e != nil || len(token) != 32 || !time.Now().Before(result.ExpiresAt) || result.ExpiresAt.After(time.Now().Add(admission.AccessTTL+5*time.Second)) {
			return admission.Enrollment{}, admission.ErrDenied
		}
	}
	return result, nil
}

// Refresh rotates the bearer access token for an active same-generation public
// session without disconnecting the handset or resetting live circuits.
func Refresh(ctx context.Context, cfg Config, endpoint, ca string) (string, time.Time, error) {
	return RefreshWithAuth(ctx, cfg, endpoint, ca, TransportAuth{})
}

// RefreshWithAuth rotates the bearer access token using optional reverse-proxy
// transport authentication.
func RefreshWithAuth(ctx context.Context, cfg Config, endpoint, ca string, auth TransportAuth) (string, time.Time, error) {
	if cfg.SubscriberID == "" {
		return "", time.Time{}, admission.ErrDenied
	}
	out, err := EnrollmentOperationWithAuth(ctx, cfg, endpoint, ca, "refresh", cfg.SubscriberID, nil, auth)
	if err != nil {
		return "", time.Time{}, err
	}
	return out.AccessToken, out.ExpiresAt, nil
}

func Enroll(ctx context.Context, path, roots, endpoint, ca string) (Config, string, error) {
	return EnrollWithAuth(ctx, path, roots, endpoint, ca, TransportAuth{})
}

func EnrollWithAuth(ctx context.Context, path, roots, endpoint, ca string, auth TransportAuth) (Config, string, error) {
	cfg, tok, _, err := enrollWithExpiry(ctx, path, roots, endpoint, ca, auth, nil)
	return cfg, tok, err
}

func EnrollExpected(ctx context.Context, path, roots, endpoint, ca, number string) (Config, string, error) {
	return EnrollExpectedWithAuth(ctx, path, roots, endpoint, ca, number, TransportAuth{})
}

func EnrollExpectedWithAuth(ctx context.Context, path, roots, endpoint, ca, number string, auth TransportAuth) (Config, string, error) {
	if !admission.IsReserved(number) {
		return Config{}, "", errors.New("protected number required")
	}
	cfg, tok, _, err := enrollWithExpiry(ctx, path, roots, endpoint, ca, auth, []string{number})
	return cfg, tok, err
}

func enrollWithExpiry(ctx context.Context, path, roots, endpoint, ca string, auth TransportAuth, expected []string) (Config, string, time.Time, error) {
	audience, err := auth.ResolveAudience(endpoint)
	if err != nil {
		return Config{}, "", time.Time{}, newHandsetError(CodeInvalidConfig, false, 0, "config", err.Error(), err)
	}
	cfg, err := PublicProfile(path, roots, audience)
	if err != nil {
		return cfg, "", time.Time{}, err
	}
	purpose := "access"
	if cfg.SubscriberID == "" {
		purpose = "enroll"
	}
	out, err := EnrollmentOperationWithAuth(ctx, cfg, endpoint, ca, purpose, cfg.SubscriberID, nil, auth, expected...)
	if err != nil {
		return cfg, "", time.Time{}, err
	}
	cfg.SubscriberID = out.SubscriberID
	cfg.Credential = out.Credential
	if err = saveProfile(path, cfg); err != nil {
		return cfg, "", time.Time{}, err
	}
	return cfg, out.AccessToken, out.ExpiresAt, nil
}
func ServePublic(ctx context.Context, path, roots, endpoint, ca string) error {
	return ServePublicWithMaxCalls(ctx, path, roots, endpoint, ca, DefaultMaxCalls)
}
func ServePublicWithMaxCalls(ctx context.Context, path, roots, endpoint, ca string, maxCalls int) error {
	return ServePaired(ctx, path, roots, endpoint, ca, maxCalls, nil)
}

// ServePaired uses existing enrolled identities when explicitly running offline.
func ServePaired(ctx context.Context, path, roots, endpoint, ca string, maxCalls int, local *LocalConfig) error {
	return ServePairedWithHeightAndAuth(ctx, path, roots, endpoint, ca, maxCalls, local, nil, TransportAuth{})
}

// ServePairedWithHeight lets a paired host opt in to an authoritative v2
// agreement clock. Each endpoint chooses its own source before registration.
func ServePairedWithHeight(ctx context.Context, path, roots, endpoint, ca string, maxCalls int, local *LocalConfig, height func() uint64) error {
	return ServePairedWithHeightAndAuth(ctx, path, roots, endpoint, ca, maxCalls, local, height, TransportAuth{})
}

// ServePairedWithAuth serves the local handset MCP session with optional
// reverse-proxy transport authentication.
func ServePairedWithAuth(ctx context.Context, path, roots, endpoint, ca string, maxCalls int, local *LocalConfig, auth TransportAuth) error {
	return ServePairedWithHeightAndAuth(ctx, path, roots, endpoint, ca, maxCalls, local, nil, auth)
}

// ServePairedWithHeightAndAuth serves the local handset MCP session with an
// optional authoritative v2 agreement clock and reverse-proxy transport
// authentication.
func ServePairedWithHeightAndAuth(ctx context.Context, path, roots, endpoint, ca string, maxCalls int, local *LocalConfig, height func() uint64, auth TransportAuth) error {
	if err := auth.Validate(); err != nil {
		return err
	}
	audience, err := auth.ResolveAudience(endpoint)
	if err != nil {
		return newHandsetError(CodeInvalidConfig, false, 0, "config", err.Error(), err)
	}
	var release func()
	defer func() {
		if release != nil {
			release()
		}
	}()
	return serveProviderWithRefreshAndAuth(ctx, func(ctx context.Context) (Config, string, time.Time, error) {
		if release == nil {
			var err error
			release, err = leaseProfile(path)
			if err != nil {
				return Config{}, "", time.Time{}, err
			}
		}
		if local != nil && local.Only {
			if _, err := os.Lstat(path); err != nil {
				return Config{}, "", time.Time{}, err
			}
			cfg, err := PublicProfile(path, roots, audience)
			cfg.Local = local
			return cfg, "", time.Time{}, err
		}
		cfg, tok, exp, err := enrollWithExpiry(ctx, path, roots, endpoint, ca, auth, nil)
		cfg.Local = local
		return cfg, tok, exp, err
	}, func(ctx context.Context, cfg Config) (string, time.Time, error) {
		return RefreshWithAuth(ctx, cfg, endpoint, ca, auth)
	}, endpoint, ca, &mcp.IOTransport{Reader: os.Stdin, Writer: os.Stdout}, height, maxCalls, auth, path)
}
