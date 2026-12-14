package exchange

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const admissionTestToken = "local-admission-test-token-not-a-real-secret"

func admissionHTTP(t *testing.T, h http.Handler, remote, token, method, session string, body io.Reader) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(method, "http://example.invalid/mcp", body)
	r.RemoteAddr = net.JoinHostPort(remote, "12345")
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	if session != "" {
		r.Header.Set("Mcp-Session-Id", session)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

type observedHTTPBody struct{ reads atomic.Int64 }

func (b *observedHTTPBody) Read([]byte) (int, error) {
	b.reads.Add(1)
	return 0, io.EOF
}

func TestHTTPAdmissionUnauthenticatedChurnPreservesHealthyPeer(t *testing.T) {
	var reached atomic.Int64
	h := newHTTPAdmission(admissionTestToken, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}), func() int { return 0 })
	h.limits.unauthorizedIPs = 4
	now := time.Now()
	h.now = func() time.Time { return now }
	body := &observedHTTPBody{}
	for i := 1; i <= 32; i++ {
		w := admissionHTTP(t, h, fmt.Sprintf("198.51.100.%d", i), "wrong", http.MethodPost, "", body)
		if w.Code != http.StatusUnauthorized && w.Code != http.StatusServiceUnavailable {
			t.Fatalf("unexpected unauthenticated churn response: %d", w.Code)
		}
	}
	if body.reads.Load() != 0 || reached.Load() != 0 || len(h.unauthorized.peers) != 4 {
		t.Fatal("unauthenticated churn read bodies, reached MCP, or exceeded the IP bound")
	}
	w := admissionHTTP(t, h, "198.51.100.1", admissionTestToken, http.MethodPost, "", strings.NewReader(`{}`))
	if w.Code != http.StatusNoContent || reached.Load() != 1 {
		t.Fatal("bad-token churn consumed the healthy authenticated peer's admission")
	}
	now = now.Add(h.limits.idleTTL + time.Second)
	w = admissionHTTP(t, h, "203.0.113.1", "wrong", http.MethodPost, "", body)
	if w.Code != http.StatusUnauthorized || len(h.unauthorized.peers) != 1 {
		t.Fatal("expired idle peer entries were not reclaimed")
	}
}

func TestHTTPAdmissionIgnoresForwardedAddressesAndRejectsMalformedOrigins(t *testing.T) {
	var reached atomic.Int64
	h := newHTTPAdmission(admissionTestToken, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached.Add(1) }), func() int { return 0 })
	now := time.Now()
	h.now = func() time.Time { return now }
	for i := 0; i < 17; i++ {
		r := httptest.NewRequest(http.MethodPost, "http://example.invalid/mcp", nil)
		r.RemoteAddr = "192.0.2.1:10000"
		r.Header.Set("X-Forwarded-For", fmt.Sprintf("198.51.100.%d", i))
		r.Header.Set("Forwarded", fmt.Sprintf("for=198.51.100.%d", i))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if i == 16 && w.Code != http.StatusTooManyRequests {
			t.Fatal("forwarded header rotation bypassed the direct-peer rate limit")
		}
	}
	if len(h.unauthorized.peers) != 1 {
		t.Fatal("untrusted forwarding headers created peer identities")
	}
	for _, origins := range [][]string{{""}, {"", "https://example.invalid"}} {
		r := httptest.NewRequest(http.MethodPost, "http://example.invalid/mcp", nil)
		r.RemoteAddr = "192.0.2.1:10000"
		r.Header.Set("Authorization", "Bearer "+admissionTestToken)
		r.Header["Origin"] = origins
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusForbidden {
			t.Fatal("empty or repeated Origin bypassed the browser boundary")
		}
	}
	w := admissionHTTP(t, h, "192.0.2.1", admissionTestToken, http.MethodPut, "", nil)
	if w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != "GET, POST, DELETE" || reached.Load() != 0 {
		t.Fatal("unsupported method reached MCP")
	}
}

func TestHTTPAdmissionRequestSaturationPreservesCleanupAndOtherPeers(t *testing.T) {
	entered := make(chan struct{}, 4)
	blocked := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(blocked) }) }
	t.Cleanup(unblock)
	h := newHTTPAdmission(admissionTestToken, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodDelete {
			entered <- struct{}{}
			<-blocked
		}
		w.WriteHeader(http.StatusNoContent)
	}), func() int { return 0 })
	h.limits.peerSlots[httpRequest], h.limits.globalSlots[httpRequest] = 2, 3
	finished := make(chan int, 3)
	start := func(ip string) {
		go func() {
			finished <- admissionHTTP(t, h, ip, admissionTestToken, http.MethodPost, "existing", strings.NewReader(`{}`)).Code
		}()
		select {
		case <-entered:
		case <-time.After(time.Second):
			t.Fatal("admitted request did not reach the handler")
		}
	}
	start("192.0.2.1")
	start("192.0.2.1")
	body := &observedHTTPBody{}
	if w := admissionHTTP(t, h, "192.0.2.1", admissionTestToken, http.MethodPost, "existing", body); w.Code != http.StatusTooManyRequests || body.reads.Load() != 0 {
		t.Fatal("saturated peer reached body work")
	}
	if w := admissionHTTP(t, h, "192.0.2.1", admissionTestToken, http.MethodDelete, "existing", nil); w.Code != http.StatusNoContent {
		t.Fatal("ordinary saturation consumed cleanup capacity")
	}
	start("192.0.2.2")
	if w := admissionHTTP(t, h, "192.0.2.3", admissionTestToken, http.MethodPost, "existing", body); w.Code != http.StatusServiceUnavailable {
		t.Fatal("global short-request capacity was exceeded")
	}
	unblock()
	for range 3 {
		if status := <-finished; status != http.StatusNoContent {
			t.Fatal("admitted request failed")
		}
	}
	if w := admissionHTTP(t, h, "192.0.2.3", admissionTestToken, http.MethodPost, "existing", strings.NewReader(`{}`)); w.Code != http.StatusNoContent {
		t.Fatal("completed requests leaked admission slots")
	}
}

func TestHTTPAdmissionRejectsBatchFanoutBeforeSDK(t *testing.T) {
	var reached atomic.Int64
	h := newHTTPAdmission(admissionTestToken, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached.Add(1) }), func() int { return 1 })
	batch := `[{"jsonrpc":"2.0","id":1,"method":"tools/list"},{"jsonrpc":"2.0","id":2,"method":"tools/list"}]`
	for _, version := range []string{"", "2025-03-26", "2025-11-25"} {
		r := httptest.NewRequest(http.MethodPost, "http://example.invalid/mcp", strings.NewReader(batch))
		r.RemoteAddr = "192.0.2.1:10000"
		r.Header.Set("Authorization", "Bearer "+admissionTestToken)
		r.Header.Set("Mcp-Session-Id", "existing")
		if version != "" {
			r.Header.Set("Mcp-Protocol-Version", version)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusBadRequest {
			t.Fatal("JSON-RPC batch could multiply one request's admission")
		}
	}
	if reached.Load() != 0 {
		t.Fatal("batch fanout reached the SDK boundary")
	}
}

func admissionMCP(t *testing.T) (*httpAdmission, *mcp.Server) {
	t.Helper()
	server := mcp.NewServer(&mcp.Implementation{Name: "http-admission-test", Version: "1"}, nil)
	transport := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, &mcp.StreamableHTTPOptions{SessionTimeout: 45 * time.Second, JSONResponse: true})
	h := newHTTPAdmission(admissionTestToken, transport, func() int {
		count := 0
		for range server.Sessions() {
			count++
		}
		return count
	})
	t.Cleanup(func() {
		for session := range server.Sessions() {
			_ = session.Close()
		}
	})
	return h, server
}

const admissionInitialize = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"admission-client","version":"1"}}}`

func initializeHTTP(t *testing.T, url string) (int, string) {
	t.Helper()
	r, err := http.NewRequest(http.MethodPost, url+"/mcp", strings.NewReader(admissionInitialize))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Authorization", "Bearer "+admissionTestToken)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "application/json, text/event-stream")
	client := &http.Client{Timeout: 2 * time.Second}
	response, err := client.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, response.Body)
	return response.StatusCode, response.Header.Get("Mcp-Session-Id")
}

func TestHTTPAdmissionCountsSessionsBeforeInitializedNotification(t *testing.T) {
	h, _ := admissionMCP(t)
	if h.limits.sessions != 1024 {
		t.Fatal("production SDK session cap changed")
	}
	// Exercise the exact production accounting at a small cap. These clients
	// never send notifications/initialized and therefore never reach g.attach.
	h.limits.sessions = 2
	server := httptest.NewServer(h)
	defer server.Close()
	for i := 1; i <= 32; i++ {
		w := admissionHTTP(t, h, fmt.Sprintf("198.51.100.%d", i), "wrong", http.MethodPost, "", strings.NewReader(admissionInitialize))
		if w.Code != http.StatusUnauthorized {
			t.Fatal("unexpected unauthenticated initialize response")
		}
	}
	if h.sessionCount() != 0 {
		t.Fatal("unauthenticated churn allocated SDK sessions")
	}
	var first string
	for i := 0; i < 2; i++ {
		status, id := initializeHTTP(t, server.URL)
		if status != http.StatusOK || id == "" {
			t.Fatalf("initialize failed: %d", status)
		}
		if i == 0 {
			first = id
		}
	}
	if h.sessionCount() != 2 {
		t.Fatal("SDK failed to retain the uninitialized sessions under test")
	}
	if status, _ := initializeHTTP(t, server.URL); status != http.StatusServiceUnavailable || h.sessionCount() != 2 {
		t.Fatal("initialize-only clients bypassed session capacity")
	}
	r, _ := http.NewRequest(http.MethodDelete, server.URL+"/mcp", nil)
	r.Header.Set("Authorization", "Bearer "+admissionTestToken)
	r.Header.Set("Mcp-Session-Id", first)
	response, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		t.Fatal("session capacity prevented cleanup")
	}
	if status, _ := initializeHTTP(t, server.URL); status != http.StatusOK {
		t.Fatal("closed session retained a capacity reservation")
	}
}

func TestHTTPAdmissionSlowBodyCannotAllocateSessionOrBlockHealthyInitialize(t *testing.T) {
	h, _ := admissionMCP(t)
	h.limits.bodyTimeout = 500 * time.Millisecond
	server := httptest.NewServer(h)
	defer server.Close()
	conn, err := net.Dial("tcp", server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	_, err = fmt.Fprintf(conn, "POST /mcp HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer %s\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nContent-Length: 1024\r\n\r\n{", server.Listener.Addr(), admissionTestToken)
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Second)
	for {
		h.mu.Lock()
		active := h.active[httpInitialize]
		h.mu.Unlock()
		if active != 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("slow body never entered its bounded bootstrap slot")
		}
		time.Sleep(time.Millisecond)
	}
	if h.sessionCount() != 0 {
		t.Fatal("incomplete request body allocated an SDK session")
	}
	if status, _ := initializeHTTP(t, server.URL); status != http.StatusOK {
		t.Fatal("slow body blocked an independent healthy initialize")
	}
	response, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusRequestTimeout || h.sessionCount() != 1 {
		t.Fatal("slow body survived its deadline or allocated a session")
	}
	if status, _ := initializeHTTP(t, server.URL); status != http.StatusOK {
		t.Fatal("timed-out body leaked its bootstrap slot")
	}
}

func TestHTTPAdmissionSSEOutlivesShortRequestAndWriteDeadlines(t *testing.T) {
	release := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(unblock)
	h := newHTTPAdmission(admissionTestToken, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, bounded := r.Context().Deadline(); bounded {
			t.Error("SSE inherited a short request deadline")
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: ready\n\n")
		w.(http.Flusher).Flush()
		select {
		case <-release:
			_, _ = io.WriteString(w, "data: still-live\n\n")
			w.(http.Flusher).Flush()
		case <-r.Context().Done():
			t.Error("healthy SSE was canceled")
		}
	}), func() int { return 1 })
	h.limits.requestTime, h.limits.writeTimeout = 20*time.Millisecond, 20*time.Millisecond
	server := httptest.NewServer(h)
	defer server.Close()
	r, _ := http.NewRequest(http.MethodGet, server.URL+"/mcp", nil)
	r.Header.Set("Authorization", "Bearer "+admissionTestToken)
	r.Header.Set("Mcp-Session-Id", "existing")
	response, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	reader := bufio.NewReader(response.Body)
	if line, err := reader.ReadString('\n'); err != nil || line != "data: ready\n" {
		t.Fatal("SSE did not flush its initial event")
	}
	time.Sleep(60 * time.Millisecond)
	unblock()
	rest, err := io.ReadAll(reader)
	if err != nil || !strings.Contains(string(rest), "data: still-live") {
		t.Fatal("SSE lifetime was bounded by a short request or write deadline")
	}
}
