package exchange

import (
	"bytes"
	"container/list"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"
)

type httpLane uint8

const (
	httpDenied httpLane = iota
	httpInitialize
	httpRequest
	httpStream
	httpCleanup
	httpLaneCount
)

type httpRate struct{ perSecond, burst float64 }

type httpAdmissionLimits struct {
	peerRates, globalRates   [httpLaneCount]httpRate
	peerSlots, globalSlots   [httpLaneCount]int
	unauthorizedIPs, peerIPs int
	sessions                 int
	idleTTL                  time.Duration
	bodyTimeout, requestTime time.Duration
	writeTimeout             time.Duration
	maxBody                  int64
}

func defaultHTTPAdmissionLimits() httpAdmissionLimits {
	return httpAdmissionLimits{
		peerRates:       [httpLaneCount]httpRate{{8, 16}, {4, 8}, {256, 512}, {}, {16, 32}},
		globalRates:     [httpLaneCount]httpRate{{64, 128}, {16, 32}, {2048, 4096}, {}, {128, 256}},
		peerSlots:       [httpLaneCount]int{0, 2, 16, 64, 4},
		globalSlots:     [httpLaneCount]int{0, 16, 128, 1024, 32},
		unauthorizedIPs: 4096, peerIPs: 1024, sessions: 1024,
		idleTTL: 2 * time.Minute, bodyTimeout: 3 * time.Second,
		requestTime: 10 * time.Second, writeTimeout: 5 * time.Second, maxBody: 160 * 1024,
	}
}

type httpBucket struct {
	tokens  float64
	updated time.Time
}

func (b *httpBucket) available(now time.Time, rate httpRate) bool {
	if b.updated.IsZero() {
		b.tokens = rate.burst
	} else {
		b.tokens = min(rate.burst, b.tokens+max(0, now.Sub(b.updated).Seconds())*rate.perSecond)
	}
	b.updated = now
	return b.tokens >= 1
}

type httpPeer struct {
	ip      netip.Addr
	last    time.Time
	rates   [httpLaneCount]httpBucket
	active  [httpLaneCount]int
	element *list.Element
}

func (p *httpPeer) idle() bool {
	for _, count := range p.active {
		if count != 0 {
			return false
		}
	}
	return true
}

type httpPeerTable struct {
	peers map[netip.Addr]*httpPeer
	order list.List
}

func (t *httpPeerTable) peer(ip netip.Addr, now time.Time, capacity int, ttl time.Duration) *httpPeer {
	if p := t.peers[ip]; p != nil {
		p.last = now
		t.order.MoveToFront(p.element)
		return p
	}
	// Expire idle entries rather than evicting active callers or resetting an
	// abusive caller's allowance under address churn. Both tables have hard caps.
	for element := t.order.Back(); element != nil; {
		p := element.Value.(*httpPeer)
		if now.Sub(p.last) < ttl {
			break
		}
		previous := element.Prev()
		if p.idle() {
			delete(t.peers, p.ip)
			t.order.Remove(element)
		}
		element = previous
	}
	if len(t.peers) >= capacity {
		return nil
	}
	p := &httpPeer{ip: ip, last: now}
	p.element = t.order.PushFront(p)
	t.peers[ip] = p
	return p
}

// httpAdmission bounds work before the MCP SDK reads a body or creates a
// session. It intentionally knows no subscriber principals: the pilot still
// uses its shared token plus separate Mother/endpoint registration proofs.
type httpAdmission struct {
	path         string
	stateless    bool
	authorize    func(*http.Request) bool
	next         http.Handler
	token        string
	sessionCount func() int
	limits       httpAdmissionLimits
	now          func() time.Time
	mu           sync.Mutex
	unauthorized httpPeerTable
	peers        httpPeerTable
	globalRates  [httpLaneCount]httpBucket
	active       [httpLaneCount]int
}

func newHTTPAdmission(token string, next http.Handler, sessionCount func() int) *httpAdmission {
	return &httpAdmission{
		path: "/mcp", next: next, token: token, sessionCount: sessionCount,
		limits: defaultHTTPAdmissionLimits(), now: time.Now,
		unauthorized: httpPeerTable{peers: make(map[netip.Addr]*httpPeer)},
		peers:        httpPeerTable{peers: make(map[netip.Addr]*httpPeer)},
	}
}

func (h *httpAdmission) acquire(ip netip.Addr, lane httpLane) (func(), int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.now()
	rateLane := lane
	if lane == httpStream {
		rateLane = httpRequest
	}
	global := &h.globalRates[rateLane]
	if !global.available(now, h.limits.globalRates[rateLane]) {
		return nil, http.StatusTooManyRequests
	}
	table, capacity := &h.peers, h.limits.peerIPs
	if lane == httpDenied {
		table, capacity = &h.unauthorized, h.limits.unauthorizedIPs
	}
	peer := table.peer(ip, now, capacity, h.limits.idleTTL)
	if peer == nil {
		return nil, http.StatusServiceUnavailable
	}
	if !peer.rates[rateLane].available(now, h.limits.peerRates[rateLane]) {
		return nil, http.StatusTooManyRequests
	}
	peer.rates[rateLane].tokens--
	if lane == httpDenied {
		global.tokens--
		return nil, 0
	}
	if peer.active[lane] >= h.limits.peerSlots[lane] {
		return nil, http.StatusTooManyRequests
	}
	if h.active[lane] >= h.limits.globalSlots[lane] {
		return nil, http.StatusServiceUnavailable
	}
	if lane == httpInitialize && h.sessionCount()+h.active[httpInitialize] >= h.limits.sessions {
		return nil, http.StatusServiceUnavailable
	}
	// A throttled or saturated peer cannot consume healthy peers' global rate.
	global.tokens--
	peer.active[lane]++
	h.active[lane]++
	return func() {
		h.mu.Lock()
		peer.active[lane]--
		h.active[lane]--
		h.mu.Unlock()
	}, 0
}

func rejectHTTP(w http.ResponseWriter, r *http.Request, status int, message string) {
	// Reject before reading an attacker's body. Closing the HTTP/1 connection
	// also prevents net/http from draining a slow unread body for keep-alive.
	r.Close = true
	w.Header().Set("Connection", "close")
	if status == http.StatusTooManyRequests || status == http.StatusServiceUnavailable {
		w.Header().Set("Retry-After", "1")
	}
	http.Error(w, message, status)
}

func (h *httpAdmission) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.URL.Path != h.path {
		rejectHTTP(w, r, http.StatusNotFound, "not found")
		return
	}
	if (h.stateless && r.Method != http.MethodPost) || (r.Method != http.MethodPost && r.Method != http.MethodGet && r.Method != http.MethodDelete) {
		w.Header().Set("Allow", "GET, POST, DELETE")
		if h.stateless {
			w.Header().Set("Allow", "POST")
		}
		rejectHTTP(w, r, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if len(r.Header.Values("Origin")) != 0 {
		rejectHTTP(w, r, http.StatusForbidden, "browser origins are not enabled")
		return
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		rejectHTTP(w, r, http.StatusBadRequest, "direct peer address required")
		return
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		rejectHTTP(w, r, http.StatusBadRequest, "direct peer address required")
		return
	}
	// Forwarded/X-Forwarded-For are untrusted here. A future public proxy needs
	// an explicit, authenticated forwarding contract before these can be used.
	ip = ip.Unmap()
	authorized := len(h.token) >= 32 && len(r.Header.Values("Authorization")) == 1 && subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+h.token)) == 1
	if h.authorize != nil {
		authorized = h.authorize(r)
	}
	if !authorized {
		_, status := h.acquire(ip, httpDenied)
		if status == 0 {
			status = http.StatusUnauthorized
		}
		rejectHTTP(w, r, status, "unauthorized or rate limited")
		return
	}
	lane := httpRequest
	switch r.Method {
	case http.MethodGet, http.MethodDelete:
		if r.Header.Get("Mcp-Session-Id") == "" || r.ContentLength > 0 || len(r.TransferEncoding) != 0 {
			rejectHTTP(w, r, http.StatusBadRequest, "session and empty body required")
			return
		}
		lane = httpStream
		if r.Method == http.MethodDelete {
			lane = httpCleanup
		}
	case http.MethodPost:
		if r.ContentLength > h.limits.maxBody {
			rejectHTTP(w, r, http.StatusRequestEntityTooLarge, "packet too large")
			return
		}
		if h.stateless || r.Header.Get("Mcp-Session-Id") == "" {
			lane = httpInitialize
		}
	}
	release, status := h.acquire(ip, lane)
	if status != 0 {
		rejectHTTP(w, r, status, "admission capacity")
		return
	}
	defer release()
	if lane == httpStream {
		// Bound individual writes, while allowing a healthy SSE stream to live
		// for the entire MCP session. No total request deadline applies to GET.
		h.next.ServeHTTP(&streamDeadlineWriter{ResponseWriter: w, timeout: h.limits.writeTimeout}, r)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), h.limits.requestTime)
	defer cancel()
	r = r.WithContext(ctx)
	controller := http.NewResponseController(w)
	_ = controller.SetReadDeadline(time.Now().Add(h.limits.bodyTimeout))
	_ = controller.SetWriteDeadline(time.Now().Add(h.limits.requestTime))
	defer func() {
		_ = controller.SetReadDeadline(time.Time{})
		_ = controller.SetWriteDeadline(time.Time{})
	}()
	if r.Method == http.MethodPost {
		body := http.MaxBytesReader(w, r.Body, h.limits.maxBody)
		raw, err := io.ReadAll(body)
		_ = body.Close()
		if err != nil {
			status := http.StatusBadRequest
			var oversized *http.MaxBytesError
			var timeout net.Error
			if errors.As(err, &oversized) {
				status = http.StatusRequestEntityTooLarge
			} else if errors.As(err, &timeout) && timeout.Timeout() {
				status = http.StatusRequestTimeout
			}
			rejectHTTP(w, r, status, "request body refused")
			return
		}
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) == 0 || trimmed[0] != '{' || !json.Valid(trimmed) {
			// Older MCP versions allow JSON-RPC batches. One HTTP admission
			// must never fan out into an unbounded set of parallel tool calls.
			rejectHTTP(w, r, http.StatusBadRequest, "one JSON-RPC object required")
			return
		}
		// The SDK allocates a session before reading its POST body. Buffer only
		// this bounded request first, so slow bodies never allocate MCP sessions.
		r.Body = io.NopCloser(bytes.NewReader(raw))
	}
	h.next.ServeHTTP(w, r)
}

type streamDeadlineWriter struct {
	http.ResponseWriter
	timeout time.Duration
}

func (w *streamDeadlineWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *streamDeadlineWriter) Write(data []byte) (int, error) {
	controller := http.NewResponseController(w.ResponseWriter)
	_ = controller.SetWriteDeadline(time.Now().Add(w.timeout))
	defer controller.SetWriteDeadline(time.Time{})
	return w.ResponseWriter.Write(data)
}

func (w *streamDeadlineWriter) Flush() { _ = w.FlushError() }

func (w *streamDeadlineWriter) FlushError() error {
	controller := http.NewResponseController(w.ResponseWriter)
	_ = controller.SetWriteDeadline(time.Now().Add(w.timeout))
	defer controller.SetWriteDeadline(time.Time{})
	return controller.Flush()
}
