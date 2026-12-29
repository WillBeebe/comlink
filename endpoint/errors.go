package endpoint

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync/atomic"

	"github.com/WillBeebe/comlink/admission"
	"github.com/WillBeebe/comlink/delivery"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// ErrorCode classifies a handset lifecycle or registration failure at the
// protocol level without relying on fragile error-string matching.
type ErrorCode string

const (
	CodeUnreachable         ErrorCode = "unreachable"
	CodeTimeout             ErrorCode = "timeout"
	CodeRateLimited         ErrorCode = "rate_limited"
	CodeUnavailable         ErrorCode = "unavailable"
	CodeUnauthorized        ErrorCode = "unauthorized"
	CodeForbidden           ErrorCode = "forbidden"
	CodeRevoked             ErrorCode = "revoked"
	CodeLiveHandsetConflict ErrorCode = "live_handset_conflict"
	CodeInvalidConfig       ErrorCode = "invalid_config"
	CodeInvalidRequest      ErrorCode = "invalid_request"
)

// HandsetError carries a structured, secret-free classification for handset
// errors (lock, config, enrollment, connect, register). Message is bounded via
// delivery.BoundReason and preserves legacy human-readable text when supplied.
type HandsetError struct {
	Code       ErrorCode `json:"code"`
	Message    string    `json:"message"`
	Retryable  bool      `json:"retryable"`
	HTTPStatus int       `json:"http_status,omitempty"`
	Phase      string    `json:"phase,omitempty"`
	err        error
}

func (e *HandsetError) Error() string {
	if e == nil {
		return ""
	}
	if e.Message != "" {
		return e.Message
	}
	if e.err != nil {
		return e.err.Error()
	}
	return string(e.Code)
}

func (e *HandsetError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.err
}

// NewError constructs a bounded HandsetError wrapping cause.
func NewError(code ErrorCode, retryable bool, status int, phase, msg string, cause error) *HandsetError {
	return newHandsetError(code, retryable, status, phase, msg, cause)
}

func newHandsetError(code ErrorCode, retryable bool, status int, phase, msg string, cause error) *HandsetError {
	if cause == nil {
		cause = errors.New(msg)
	}
	if msg == "" {
		msg = cause.Error()
	}
	msg = delivery.BoundReason(errors.New(msg))
	if msg == "" {
		msg = string(code)
	}
	return &HandsetError{
		Code:       code,
		Message:    msg,
		Retryable:  retryable,
		HTTPStatus: status,
		Phase:      phase,
		err:        cause,
	}
}

// ClassifyError maps an HTTP status or transport error into a HandsetError.
func ClassifyError(status int, err error, phase, msg string) *HandsetError {
	return classifyHTTPOrNet(status, err, phase, msg)
}

func classifyHTTPOrNet(status int, err error, phase, msg string) *HandsetError {
	var existing *HandsetError
	if errors.As(err, &existing) {
		return existing
	}
	lower := ""
	if err != nil {
		lower = strings.ToLower(err.Error())
	}
	switch {
	case errors.Is(err, context.DeadlineExceeded) || status == http.StatusRequestTimeout:
		return newHandsetError(CodeTimeout, true, status, phase, msg, err)
	case isNetTimeout(err):
		return newHandsetError(CodeTimeout, true, status, phase, msg, err)
	case errors.Is(err, context.Canceled):
		return newHandsetError(CodeUnreachable, false, status, phase, msg, err)
	case status == http.StatusTooManyRequests || errors.Is(err, admission.ErrCapacity) || strings.Contains(lower, "session capacity"):
		return newHandsetError(CodeRateLimited, true, status, phase, msg, err)
	case status == http.StatusBadGateway || status == http.StatusServiceUnavailable || status == http.StatusGatewayTimeout || strings.Contains(lower, "exchange unavailable"):
		return newHandsetError(CodeUnavailable, true, status, phase, msg, err)
	case status == http.StatusForbidden:
		if strings.Contains(lower, "revok") {
			return newHandsetError(CodeRevoked, false, status, phase, msg, err)
		}
		return newHandsetError(CodeForbidden, false, status, phase, msg, err)
	case status == http.StatusUnauthorized || errors.Is(err, admission.ErrDenied):
		if strings.Contains(lower, "revok") {
			return newHandsetError(CodeRevoked, false, status, phase, msg, err)
		}
		return newHandsetError(CodeUnauthorized, false, status, phase, msg, err)
	case strings.Contains(lower, "revok"):
		return newHandsetError(CodeRevoked, false, status, phase, msg, err)
	case strings.Contains(lower, "already registered") || strings.Contains(lower, "already has a live handset"):
		return newHandsetError(CodeLiveHandsetConflict, true, status, phase, msg, err)
	case status == 0:
		return newHandsetError(CodeUnreachable, true, 0, phase, msg, err)
	case status >= 500:
		return newHandsetError(CodeUnavailable, true, status, phase, msg, err)
	case status >= 400:
		return newHandsetError(CodeInvalidRequest, false, status, phase, msg, err)
	default:
		return newHandsetError(CodeUnreachable, true, status, phase, msg, err)
	}
}

func classifyRegisterRPCError(status int, err error) *HandsetError {
	var existing *HandsetError
	if errors.As(err, &existing) {
		return existing
	}
	lower := ""
	if err != nil {
		lower = strings.ToLower(err.Error())
	}
	switch {
	case strings.Contains(lower, "already registered") || strings.Contains(lower, "already has a live handset"):
		return newHandsetError(CodeLiveHandsetConflict, true, status, "register", "", err)
	case strings.Contains(lower, "registration proof") || strings.Contains(lower, "mother admission") || strings.Contains(lower, "admission refused") || strings.Contains(lower, "unauthorized"):
		return newHandsetError(CodeUnauthorized, false, status, "register", "", err)
	case strings.Contains(lower, "max_calls") || strings.Contains(lower, "invalid owner introduction"):
		return newHandsetError(CodeInvalidRequest, false, status, "register", "", err)
	case status >= 200 && status < 300:
		// JSON-RPC tool error delivered over an HTTP 200 MCP response.
		return classifyHTTPOrNet(0, err, "register", "")
	default:
		return classifyHTTPOrNet(status, err, "register", "")
	}
}

func isNetTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// AsError extracts a *HandsetError or wraps err as CodeInvalidRequest.
func AsError(err error) *HandsetError { return asHandsetError(err) }

func asHandsetError(err error) *HandsetError {
	var he *HandsetError
	if errors.As(err, &he) {
		return he
	}
	return newHandsetError(CodeInvalidRequest, false, 0, "register", "", err)
}

type statusTransport struct {
	base   http.RoundTripper
	status *atomic.Int32
}

func (t statusTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(r)
	if t.status != nil {
		if resp != nil {
			t.status.Store(int32(resp.StatusCode))
		} else if r.Context().Err() == nil {
			t.status.Store(0)
		}
	}
	return resp, err
}

func firstToolText(r *mcp.CallToolResult) string {
	if r == nil {
		return ""
	}
	for _, c := range r.Content {
		if tc, ok := c.(*mcp.TextContent); ok && tc.Text != "" {
			return tc.Text
		}
	}
	return ""
}
