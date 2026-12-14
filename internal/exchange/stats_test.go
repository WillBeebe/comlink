package exchange

import (
	"context"
	"errors"
	"github.com/WillBeebe/comlink/internal/authority"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestStatsHTTP(t *testing.T) {
	reads := 0
	h := newStatsHandler(func(context.Context) (authority.PublicStats, error) {
		reads++
		return authority.PublicStats{Version: 1, NumbersRegistered: "2", MessagesAccepted: "9007199254740993", Completeness: "lower_bound"}, nil
	}, []string{"https://example.com"})
	get := func(method, origin, tag string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "https://api.example.com/stats", nil)
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		r.Header.Set("If-None-Match", tag)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	w := get("GET", "https://example.com", "")
	if w.Code != 200 || w.Header().Get("Access-Control-Allow-Origin") != "https://example.com" || w.Header().Get("Access-Control-Allow-Credentials") != "" {
		t.Fatal(w)
	}
	if w = get("GET", "https://example.com", w.Header().Get("ETag")); w.Code != 304 || reads != 1 {
		t.Fatal("cache", w, reads)
	}
	if get("GET", "https://evil.invalid", "").Code != 403 || get("POST", "", "").Code != 405 {
		t.Fatal("boundary")
	}
	for i := 0; i < 118; i++ {
		get("GET", "", "")
	}
	if get("GET", "", "").Code != http.StatusTooManyRequests {
		t.Fatal("unbounded stats")
	}
	failed := newStatsHandler(func(context.Context) (authority.PublicStats, error) {
		return authority.PublicStats{}, errors.New("private database detail")
	}, nil)
	r := httptest.NewRequest("GET", "https://api.example.com/stats", nil)
	w = httptest.NewRecorder()
	failed.ServeHTTP(w, r)
	if w.Code != 503 || w.Body.String() != "telemetry unavailable\n" {
		t.Fatal(w)
	}
	// Empty origin allowlist permits non-browser GET but refuses arbitrary browser Origin.
	closedOrigin := newStatsHandler(func(context.Context) (authority.PublicStats, error) {
		return authority.PublicStats{Version: 1, NumbersRegistered: "0", MessagesAccepted: "0", Completeness: "lower_bound"}, nil
	}, nil)
	r = httptest.NewRequest("GET", "https://api.example.com/stats", nil)
	r.Header.Set("Origin", "https://example.com")
	w = httptest.NewRecorder()
	closedOrigin.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatalf("expected 403 when origin allowlist empty, got %d", w.Code)
	}
	if _, err := ParseStatsOrigins("https://example.com,http://127.0.0.1:3000"); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"*", "https://*.example.com", "http://example.com", "https://example.com/path", "https://user:pass@example.com"} {
		if _, err := ParseStatsOrigins(bad); err == nil {
			t.Fatalf("accepted invalid origin %q", bad)
		}
	}
}
func TestAcceptedResult(t *testing.T) {
	for _, s := range []string{`{"error":"replay"}`, `{"result":null}`, `{"result":{},"error":"bad"}`, `nope`} {
		if acceptedResult([]byte(s)) {
			t.Fatal(s)
		}
	}
	if !acceptedResult([]byte(`{"id":"test-circuit","phase":"accepted"}`)) {
		t.Fatal("valid acceptance")
	}
}
