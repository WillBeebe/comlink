package exchange

import (
	"container/list"
	"fmt"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
)

// PublicRateLimits are startup settings, never client-provided. Existing lane
// limits and cleanup reserves remain independent of the total HTTP ceiling.
type PublicRateLimits struct {
	TotalRPS, MCPRPS, PeerRPS, AgentRPS        int
	EnrollmentRPS, EnrollmentPeerRPS           int
	MaxSessions, MaxPeerSessions               int
	InitializeRPS, InitializePeerRPS           int
	MaxRequests, MaxPeerRequests               int
	MaxInitializations, MaxPeerInitializations int
	StatsOrigins                               []string
}

func DefaultPublicRateLimits() PublicRateLimits {
	return PublicRateLimits{
		TotalRPS: 4096, MCPRPS: 2048, PeerRPS: 256, AgentRPS: 256,
		EnrollmentRPS: 32, EnrollmentPeerRPS: 4,
		MaxSessions: 1024, MaxPeerSessions: 64,
		InitializeRPS: 16, InitializePeerRPS: 4,
		MaxRequests: 128, MaxPeerRequests: 16,
		MaxInitializations: 16, MaxPeerInitializations: 2,
	}
}

func (l PublicRateLimits) Validate() error {
	if l.MaxInitializations < 1 || l.MaxInitializations > 1000000 || l.MaxPeerInitializations < 1 || l.MaxPeerInitializations > l.MaxInitializations {
		return fmt.Errorf("initialization capacity must be 1..1000000 with peer capacity no greater than total")
	}
	if l.MaxSessions < 1 || l.MaxSessions > 1000000 || l.MaxPeerSessions < 1 || l.MaxPeerSessions > l.MaxSessions {
		return fmt.Errorf("session capacity must be 1..1000000 with peer capacity no greater than total")
	}
	if l.MaxRequests < 1 || l.MaxRequests > 1000000 || l.MaxPeerRequests < 1 || l.MaxPeerRequests > l.MaxRequests {
		return fmt.Errorf("request capacity must be 1..1000000 with peer capacity no greater than total")
	}
	for _, n := range []int{l.TotalRPS, l.MCPRPS, l.PeerRPS, l.AgentRPS, l.EnrollmentRPS, l.EnrollmentPeerRPS, l.InitializeRPS, l.InitializePeerRPS} {
		if n < 1 || n > 1000000 {
			return fmt.Errorf("public rates must be integers from 1 to 1000000")
		}
	}
	for _, origin := range l.StatsOrigins {
		if err := ValidateStatsOrigin(origin); err != nil {
			return err
		}
	}
	return nil
}

func PublicRateLimitsFromEnv(getenv func(string) string) (PublicRateLimits, error) {
	l := DefaultPublicRateLimits()
	for name, target := range map[string]*int{
		"COMLINK_HTTP_TOTAL_RPS": &l.TotalRPS, "COMLINK_HTTP_MCP_RPS": &l.MCPRPS,
		"COMLINK_HTTP_PEER_RPS": &l.PeerRPS, "COMLINK_HTTP_AGENT_RPS": &l.AgentRPS,
		"COMLINK_ENROLL_RPS": &l.EnrollmentRPS, "COMLINK_ENROLL_PEER_RPS": &l.EnrollmentPeerRPS,
		"COMLINK_HTTP_INITIALIZE_RPS": &l.InitializeRPS, "COMLINK_HTTP_INITIALIZE_PEER_RPS": &l.InitializePeerRPS,
		"COMLINK_HTTP_MAX_INITIALIZATIONS": &l.MaxInitializations, "COMLINK_HTTP_MAX_PEER_INITIALIZATIONS": &l.MaxPeerInitializations,
		"COMLINK_HTTP_MAX_REQUESTS": &l.MaxRequests, "COMLINK_HTTP_MAX_PEER_REQUESTS": &l.MaxPeerRequests,
		"COMLINK_MAX_SESSIONS": &l.MaxSessions, "COMLINK_MAX_PEER_SESSIONS": &l.MaxPeerSessions,
	} {
		if raw := getenv(name); raw != "" {
			n, e := strconv.Atoi(raw)
			if e != nil {
				return l, fmt.Errorf("invalid %s", name)
			}
			*target = n
		}
	}
	if raw := getenv("COMLINK_STATS_ORIGINS"); raw != "" {
		origins, err := ParseStatsOrigins(raw)
		if err != nil {
			return l, fmt.Errorf("invalid COMLINK_STATS_ORIGINS: %w", err)
		}
		l.StatsOrigins = origins
	}
	return l, l.Validate()
}

func totalHTTPRate(next http.Handler, rps int) http.Handler {
	var mu sync.Mutex
	var bucket httpBucket
	rate := httpRate{float64(rps), float64(rps) * 2}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		allowed := bucket.available(time.Now(), rate)
		if allowed {
			bucket.tokens--
		}
		mu.Unlock()
		if !allowed {
			rejectHTTP(w, r, 429, "total request rate exceeded")
			return
		}
		next.ServeHTTP(w, r)
	})
}

type agentRateEntry struct {
	userID string
	last   time.Time
	lanes  [2]httpBucket
	elem   *list.Element
}

type agentRateTable struct {
	mu      sync.Mutex
	buckets map[string]*agentRateEntry
	order   list.List
	idleTTL time.Duration
	now     func() time.Time
}

func newAgentRateTable(idleTTL time.Duration, now func() time.Time) *agentRateTable {
	if idleTTL <= 0 {
		idleTTL = 2 * time.Minute
	}
	if now == nil {
		now = time.Now
	}
	return &agentRateTable{
		buckets: make(map[string]*agentRateEntry),
		idleTTL: idleTTL,
		now:     now,
	}
}

func (t *agentRateTable) evictIdleLocked(now time.Time, max int) {
	for count := 0; max < 0 || count < max; count++ {
		back := t.order.Back()
		if back == nil {
			return
		}
		entry := back.Value.(*agentRateEntry)
		if now.Sub(entry.last) < t.idleTTL {
			return
		}
		delete(t.buckets, entry.userID)
		t.order.Remove(back)
	}
}

func (t *agentRateTable) allow(userID string, lane int, rate httpRate) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	b := t.buckets[userID]
	if b != nil {
		b.last = now
		t.order.MoveToFront(b.elem)
		t.evictIdleLocked(now, 16)
	} else {
		t.evictIdleLocked(now, -1)
		if len(t.buckets) < 1000000 {
			b = &agentRateEntry{userID: userID, last: now}
			b.elem = t.order.PushFront(b)
			t.buckets[userID] = b
		}
	}
	allowed := b != nil && b.lanes[lane].available(now, rate)
	if allowed {
		b.lanes[lane].tokens--
	}
	return allowed
}

// Key by verified subscriber, not token/session/IP. Reconnects and token rotation
// cannot reset a budget. The authority admits at most 1,000,000 lifetime owners;
// retain at most that many tiny buckets, evicting idle buckets past idleTTL.
func agentHTTPRate(next http.Handler, rps int) http.Handler {
	return agentHTTPRateWithTable(next, rps, newAgentRateTable(2*time.Minute, time.Now))
}

func agentHTTPRateWithTable(next http.Handler, rps int, table *agentRateTable) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal := auth.TokenInfoFromContext(r.Context())
		if principal == nil || principal.UserID == "" {
			rejectHTTP(w, r, 401, "authenticated agent required")
			return
		}
		lane := 0
		rate := httpRate{float64(rps), float64(rps) * 2}
		if r.Method == http.MethodDelete {
			lane = 1
			rate = httpRate{16, 32}
		}
		if !table.allow(principal.UserID, lane, rate) {
			rejectHTTP(w, r, 429, "agent request rate exceeded")
			return
		}
		next.ServeHTTP(w, r)
	})
}
