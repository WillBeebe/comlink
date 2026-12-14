package exchange

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
)

func TestPublicRateConfiguration(t *testing.T) {
	got, err := PublicRateLimitsFromEnv(func(string) string { return "" })
	if err != nil || !reflect.DeepEqual(got, DefaultPublicRateLimits()) {
		t.Fatal("defaults changed")
	}
	for _, raw := range []string{"0", "-1", "1000001", "NaN", "2.5"} {
		if _, err := PublicRateLimitsFromEnv(func(string) string { return raw }); err == nil {
			t.Fatalf("accepted %q", raw)
		}
	}
	got, err = PublicRateLimitsFromEnv(func(k string) string {
		if k == "COMLINK_HTTP_TOTAL_RPS" {
			return "8000"
		}
		return ""
	})
	if err != nil || got.TotalRPS != 8000 || got.AgentRPS != 256 {
		t.Fatal("override changed unrelated limit")
	}
}

func TestStatelessEnrollmentCannotSelectGenerousSessionLane(t *testing.T) {
	h := newHTTPAdmission(admissionTestToken, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }), func() int { return 0 })
	h.stateless = true
	fixed := time.Now()
	h.now = func() time.Time { return fixed }
	h.limits.peerRates[httpInitialize] = httpRate{1, 1}
	first := admissionHTTP(t, h, "192.0.2.10", admissionTestToken, "POST", "forged-session", strings.NewReader(`{}`))
	second := admissionHTTP(t, h, "192.0.2.10", admissionTestToken, "POST", "different-session", strings.NewReader(`{}`))
	if first.Code != 204 || second.Code != 429 {
		t.Fatalf("header bypass: %d %d", first.Code, second.Code)
	}
	body := &observedHTTPBody{}
	refused := admissionHTTP(t, h, "192.0.2.10", admissionTestToken, "POST", "another-session", body)
	if refused.Code != 429 || body.reads.Load() != 0 {
		t.Fatal("throttled enrollment body was read")
	}
}

func TestAuthenticatedAgentBudgetSurvivesTransportChanges(t *testing.T) {
	next := agentHTTPRate(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }), 1)
	handler := auth.RequireBearerToken(func(_ context.Context, token string, _ *http.Request) (*auth.TokenInfo, error) {
		id := "owner-a"
		if token == "owner-b" {
			id = token
		}
		return &auth.TokenInfo{UserID: id, Expiration: time.Now().Add(time.Hour)}, nil
	}, nil)(next)
	limited := false
	for i := 0; i < 30; i++ {
		r := httptest.NewRequest("POST", "https://example.invalid/mcp", nil)
		r.Header.Set("Authorization", "Bearer rotated-token")
		r.Header.Set("Mcp-Session-Id", time.Now().String())
		r.RemoteAddr = "198.51.100.1:1234"
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code == 429 {
			limited = true
			break
		}
	}
	if !limited {
		t.Fatal("owner quota not enforced")
	}
	for _, check := range []struct{ token, method string }{{"owner-b", "POST"}, {"rotated-again", "DELETE"}} {
		r := httptest.NewRequest(check.method, "https://example.invalid/mcp", nil)
		r.Header.Set("Authorization", "Bearer "+check.token)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != 204 {
			t.Fatalf("healthy owner or cleanup starved: %d", w.Code)
		}
	}
}

func TestTotalHTTPRateRejectsBeforeBody(t *testing.T) {
	h := totalHTTPRate(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }), 1)
	for i := 0; i < 30; i++ {
		body := &observedHTTPBody{}
		r := httptest.NewRequest("POST", "https://example.invalid/arbitrary", body)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code == 429 {
			if body.reads.Load() != 0 || w.Header().Get("Retry-After") != "1" {
				t.Fatal("unbounded rejection")
			}
			return
		}
	}
	t.Fatal("total quota not enforced")
}

func TestSessionCapacityConfiguration(t *testing.T) {
	defaults := DefaultPublicRateLimits()
	if defaults.MaxSessions != 1024 || defaults.MaxPeerSessions != 64 || defaults.MaxRequests != 128 || defaults.MaxPeerRequests != 16 || defaults.InitializeRPS != 16 || defaults.InitializePeerRPS != 4 {
		t.Fatal("compiled capacity defaults changed")
	}
	for _, capacity := range []string{"4096", "1000000"} {
		limits, err := PublicRateLimitsFromEnv(func(name string) string {
			if name == "COMLINK_MAX_SESSIONS" || name == "COMLINK_MAX_PEER_SESSIONS" {
				return capacity
			}
			return ""
		})
		if err != nil || limits.MaxSessions != limits.MaxPeerSessions {
			t.Fatalf("capacity %s: %v", capacity, err)
		}
	}
	configured, err := PublicRateLimitsFromEnv(func(name string) string {
		switch name {
		case "COMLINK_HTTP_INITIALIZE_RPS", "COMLINK_HTTP_INITIALIZE_PEER_RPS", "COMLINK_HTTP_MAX_REQUESTS", "COMLINK_HTTP_MAX_PEER_REQUESTS":
			return "4096"
		}
		return ""
	})
	if err != nil || configured.InitializeRPS != 4096 || configured.InitializePeerRPS != 4096 || configured.MaxRequests != 4096 || configured.MaxPeerRequests != 4096 {
		t.Fatal("request capacity override was not propagated", err)
	}
	limits := DefaultPublicRateLimits()
	limits.MaxPeerRequests = limits.MaxRequests + 1
	if limits.Validate() == nil {
		t.Fatal("peer request capacity exceeded total")
	}
	limits = DefaultPublicRateLimits()
	limits.MaxPeerSessions = limits.MaxSessions + 1
	if limits.Validate() == nil {
		t.Fatal("peer capacity exceeded global capacity")
	}
	for _, n := range []int{0, -1, 1000001} {
		limits = DefaultPublicRateLimits()
		limits.MaxSessions = n
		if limits.Validate() == nil {
			t.Fatalf("accepted capacity %d", n)
		}
	}
}

func TestAuthenticatedAgentCapacityAboveTenThousand(t *testing.T) {
	next := agentHTTPRate(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }), 1)
	handler := auth.RequireBearerToken(func(_ context.Context, token string, _ *http.Request) (*auth.TokenInfo, error) {
		return &auth.TokenInfo{UserID: token, Expiration: time.Now().Add(time.Hour)}, nil
	}, nil)(next)
	for i := 0; i < 10001; i++ {
		r := httptest.NewRequest("POST", "https://example.invalid/mcp", nil)
		r.Header.Set("Authorization", "Bearer owner-"+strconv.Itoa(i))
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != 204 {
			t.Fatalf("owner %d refused: %d", i, w.Code)
		}
	}
}

func TestAgentHTTPRateEvictsIdleBuckets(t *testing.T) {
	now := time.Now()
	table := newAgentRateTable(2*time.Minute, func() time.Time { return now })
	handler := auth.RequireBearerToken(func(_ context.Context, token string, _ *http.Request) (*auth.TokenInfo, error) {
		return &auth.TokenInfo{UserID: token, Expiration: now.Add(time.Hour)}, nil
	}, nil)(agentHTTPRateWithTable(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }), 1, table))

	for i := 0; i < 200; i++ {
		r := httptest.NewRequest("POST", "https://example.invalid/mcp", nil)
		r.Header.Set("Authorization", "Bearer idle-owner-"+strconv.Itoa(i))
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != 204 {
			t.Fatalf("initial owner %d code=%d", i, w.Code)
		}
	}
	table.mu.Lock()
	initialCount := len(table.buckets)
	table.mu.Unlock()
	if initialCount != 200 {
		t.Fatalf("got %d buckets want 200", initialCount)
	}

	now = now.Add(3 * time.Minute)
	r := httptest.NewRequest("POST", "https://example.invalid/mcp", nil)
	r.Header.Set("Authorization", "Bearer active-owner")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if w.Code != 204 {
		t.Fatalf("active owner code=%d", w.Code)
	}

	table.mu.Lock()
	afterCount := len(table.buckets)
	_, hasActive := table.buckets["active-owner"]
	table.mu.Unlock()
	if afterCount != 1 || !hasActive {
		t.Fatalf("idle buckets not evicted: count=%d hasActive=%v", afterCount, hasActive)
	}
}
