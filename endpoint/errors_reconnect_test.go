package endpoint

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/WillBeebe/comlink/admission"
	"github.com/WillBeebe/nexum/v3/circuit"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type timeoutNetErr struct{}

func (timeoutNetErr) Error() string   { return "i/o timeout" }
func (timeoutNetErr) Timeout() bool   { return true }
func (timeoutNetErr) Temporary() bool { return true }

func mintTestConfig(t *testing.T, suffix string) (Config, map[string]string) {
	t.Helper()
	mother, err := circuit.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	mpub, err := mother.Public()
	if err != nil {
		t.Fatal(err)
	}
	roots := map[string]string{"mother00": base64.StdEncoding.EncodeToString(mpub.Signing)}
	id, err := circuit.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := id.Public()
	if err != nil {
		t.Fatal(err)
	}
	num := "mother00" + strings.Repeat(suffix, 120)
	cred, err := circuit.Mint(mother, num, pub)
	if err != nil {
		t.Fatal(err)
	}
	return Config{Identity: id, Credential: cred, Roots: roots}, roots
}

func TestHandsetErrorClassification(t *testing.T) {
	cases := []struct {
		name      string
		err       *HandsetError
		wantCode  ErrorCode
		retryable bool
		wantIs    error
	}{
		{"unreachable", classifyHTTPOrNet(0, errors.New("dial tcp: connection refused"), "connect", ""), CodeUnreachable, true, nil},
		{"deadline", classifyHTTPOrNet(0, context.DeadlineExceeded, "connect", ""), CodeTimeout, true, context.DeadlineExceeded},
		{"net_timeout", classifyHTTPOrNet(0, timeoutNetErr{}, "enroll", ""), CodeTimeout, true, nil},
		{"canceled", classifyHTTPOrNet(0, context.Canceled, "connect", ""), CodeUnreachable, false, context.Canceled},
		{"401", classifyHTTPOrNet(http.StatusUnauthorized, errors.New("unauthorized"), "connect", ""), CodeUnauthorized, false, nil},
		{"403", classifyHTTPOrNet(http.StatusForbidden, errors.New("forbidden"), "connect", ""), CodeForbidden, false, nil},
		{"403_revoked", classifyHTTPOrNet(http.StatusForbidden, errors.New("credential revoked"), "connect", ""), CodeRevoked, false, nil},
		{"429", classifyHTTPOrNet(http.StatusTooManyRequests, errors.New("too many"), "enroll", ""), CodeRateLimited, true, nil},
		{"503", classifyHTTPOrNet(http.StatusServiceUnavailable, errors.New("unavailable"), "connect", ""), CodeUnavailable, true, nil},
		{"denied_unwrap", classifyHTTPOrNet(http.StatusUnauthorized, admission.ErrDenied, "enroll", ""), CodeUnauthorized, false, admission.ErrDenied},
		{"already_registered", classifyRegisterRPCError(http.StatusOK, errors.New("already registered")), CodeLiveHandsetConflict, true, nil},
		{"bad_proof", classifyRegisterRPCError(http.StatusOK, errors.New("registration proof or Mother admission failed")), CodeUnauthorized, false, nil},
		{"bad_max_calls", classifyRegisterRPCError(http.StatusOK, errors.New("max_calls must be between 1 and 128")), CodeInvalidRequest, false, nil},
		{"exchange_unavail_200", classifyRegisterRPCError(http.StatusOK, errors.New("exchange unavailable")), CodeUnavailable, true, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.err.Code != tc.wantCode || tc.err.Retryable != tc.retryable {
				t.Fatalf("got code=%q retryable=%v, want code=%q retryable=%v (msg=%q)",
					tc.err.Code, tc.err.Retryable, tc.wantCode, tc.retryable, tc.err.Message)
			}
			if tc.wantIs != nil && !errors.Is(tc.err, tc.wantIs) {
				t.Fatalf("errors.Is(%v, %v) = false", tc.err, tc.wantIs)
			}
		})
	}
	sanitized := newHandsetError(CodeUnreachable, true, 0, "enroll", "line1\nline2\t\x00"+strings.Repeat("x", 300), nil)
	if strings.ContainsAny(sanitized.Message, "\n\t\x00") || len(sanitized.Message) > 160 {
		t.Fatalf("message not bounded/sanitized: len=%d msg=%q", len(sanitized.Message), sanitized.Message)
	}
}

func TestLeaseProfileConflictStructuredError(t *testing.T) {
	prof := filepath.Join(t.TempDir(), "handset.json")
	release, err := leaseProfile(prof)
	if err != nil {
		t.Fatalf("first leaseProfile: %v", err)
	}
	defer release()

	if _, err := leaseProfile(prof); err == nil {
		t.Fatal("expected second leaseProfile to fail")
	} else {
		var he *HandsetError
		if !errors.As(err, &he) {
			t.Fatalf("expected *HandsetError, got %T: %v", err, err)
		}
		if he.Code != CodeLiveHandsetConflict || !he.Retryable || he.Phase != "lock" {
			t.Fatalf("unexpected HandsetError: %+v", he)
		}
		if !strings.Contains(strings.ToLower(err.Error()), "already has a live handset") {
			t.Fatalf("legacy text lost: %q", err.Error())
		}
	}
}

func TestEnrollmentOperationClassifiesConnectAndMidCallErrors(t *testing.T) {
	cfg, _ := mintTestConfig(t, "e")

	// 1. Unreachable closed port -> CodeUnreachable with legacy message.
	closedSrv := httptest.NewServer(http.NotFoundHandler())
	closedURL := closedSrv.URL
	closedSrv.Close()
	_, err := EnrollmentOperation(context.Background(), cfg, closedURL+"/mcp", "", "enroll", "", nil)
	var he *HandsetError
	if !errors.As(err, &he) || he.Code != CodeUnreachable || !he.Retryable || he.Message != "enrollment connection failed" {
		t.Fatalf("closed port got err=%v he=%+v", err, he)
	}

	// 2. HTTP status codes on /enroll/mcp initialize.
	for _, tc := range []struct {
		status int
		code   ErrorCode
		retry  bool
	}{
		{http.StatusUnauthorized, CodeUnauthorized, false},
		{http.StatusForbidden, CodeForbidden, false},
		{http.StatusTooManyRequests, CodeRateLimited, true},
		{http.StatusServiceUnavailable, CodeUnavailable, true},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "status", tc.status)
		}))
		_, err := EnrollmentOperation(context.Background(), cfg, srv.URL+"/mcp", "", "enroll", "", nil)
		srv.Close()
		var got *HandsetError
		if !errors.As(err, &got) || got.Code != tc.code || got.Retryable != tc.retry || got.HTTPStatus != tc.status {
			t.Fatalf("status %d: got err=%v he=%+v want code=%q retry=%v", tc.status, err, got, tc.code, tc.retry)
		}
	}

	// 3. Mid-call TCP drop during identity.challenge must NOT collapse to admission.ErrDenied.
	var postCount atomic.Int32
	enrollSrv := mcp.NewServer(&mcp.Implementation{Name: "test-enroll", Version: "1"}, &mcp.ServerOptions{
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	mcp.AddTool(enrollSrv, &mcp.Tool{Name: "identity.challenge", Description: "deny"}, func(context.Context, *mcp.CallToolRequest, map[string]any) (*mcp.CallToolResult, any, error) {
		return nil, nil, admission.ErrDenied
	})
	base := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return enrollSrv }, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true})
	var dropChallenge atomic.Bool
	dropChallenge.Store(true)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && dropChallenge.Load() {
			body, _ := io.ReadAll(r.Body)
			r.Body = io.NopCloser(strings.NewReader(string(body)))
			if strings.Contains(string(body), "identity.challenge") {
				postCount.Add(1)
				if hj, ok := w.(http.Hijacker); ok {
					if conn, _, e := hj.Hijack(); e == nil {
						_ = conn.Close()
						return
					}
				}
			}
		}
		base.ServeHTTP(w, r)
	}))
	defer srv.Close()

	_, err = EnrollmentOperation(context.Background(), cfg, srv.URL+"/mcp", "", "enroll", "", nil)
	if !errors.As(err, &he) || he.Code == CodeUnauthorized || errors.Is(err, admission.ErrDenied) || !he.Retryable {
		t.Fatalf("mid-call TCP drop misclassified as auth denial: err=%v he=%+v (drops=%d)", err, he, postCount.Load())
	}

	// 4. Explicit tool IsError denial preserves admission.ErrDenied unwrap and CodeUnauthorized.
	dropChallenge.Store(false)
	_, err = EnrollmentOperation(context.Background(), cfg, srv.URL+"/mcp", "", "enroll", "", nil)
	if !errors.As(err, &he) || he.Code != CodeUnauthorized || he.Retryable || !errors.Is(err, admission.ErrDenied) {
		t.Fatalf("tool denial misclassified: err=%v he=%+v", err, he)
	}
}
