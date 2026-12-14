package exchange

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/WillBeebe/comlink/internal/authority"
)

// ParseStatsOrigins validates a comma-separated list of explicit browser origins
// allowed to read GET /stats cross-origin (for example "https://comlink.fyi").
// Wildcards, credentials, paths, queries, and fragments are refused.
func ParseStatsOrigins(raw string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	seen := make(map[string]bool, len(parts))
	for _, part := range parts {
		origin := strings.TrimSpace(part)
		if origin == "" {
			continue
		}
		if err := ValidateStatsOrigin(origin); err != nil {
			return nil, err
		}
		if !seen[origin] {
			seen[origin] = true
			out = append(out, origin)
		}
	}
	return out, nil
}

// ValidateStatsOrigin checks that origin is a strict scheme://host[:port] origin.
func ValidateStatsOrigin(origin string) error {
	u, err := url.Parse(origin)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.Fragment != "" || strings.Contains(u.Host, "*") {
		return fmt.Errorf("invalid stats origin %q", origin)
	}
	if u.Scheme == "http" {
		host := u.Hostname()
		if host != "localhost" && host != "127.0.0.1" && host != "::1" {
			return fmt.Errorf("non-loopback stats origin must use https: %q", origin)
		}
	}
	return nil
}

// Explicit origin allowlist; never reflect arbitrary origins or send credentials.
func newStatsHandler(read func(context.Context) (authority.PublicStats, error), allowedOrigins []string) http.Handler {
	allowed := make(map[string]bool, len(allowedOrigins))
	for _, o := range allowedOrigins {
		if ValidateStatsOrigin(o) == nil {
			allowed[o] = true
		}
	}
	var mu sync.Mutex
	var refreshMu sync.Mutex
	var body []byte
	var etag string
	var refreshed, window time.Time
	var requests int
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Vary", "Origin")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		origin := r.Header.Get("Origin")
		if len(r.Header.Values("Origin")) > 1 || (origin != "" && !allowed[origin]) {
			http.Error(w, "origin refused", http.StatusForbidden)
			return
		}
		if origin != "" {
			w.Header().Set("Access-Control-Allow-Origin", origin)
		}
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			http.Error(w, "method refused", 405)
			return
		}
		if r.URL.RawQuery != "" || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			http.Error(w, "resource refused", 400)
			return
		}
		mu.Lock()
		now := time.Now()
		if now.Sub(window) >= time.Second {
			window = now
			requests = 0
		}
		requests++
		if requests > 120 {
			mu.Unlock()
			w.Header().Set("Retry-After", "1")
			http.Error(w, "rate exceeded", 429)
			return
		}
		lifetime := 60 * time.Second
		if body == nil {
			lifetime = 5 * time.Second
		}
		needsRefresh := refreshed.IsZero() || now.Sub(refreshed) >= lifetime
		curBody, curETag := body, etag
		mu.Unlock()
		if needsRefresh {
			refreshMu.Lock()
			mu.Lock()
			now = time.Now()
			lifetime = 60 * time.Second
			if body == nil {
				lifetime = 5 * time.Second
			}
			needsRefresh = refreshed.IsZero() || now.Sub(refreshed) >= lifetime
			curBody, curETag = body, etag
			mu.Unlock()
			if needsRefresh {
				ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
				stats, err := read(ctx)
				cancel()
				var nextBody []byte
				var nextETag string
				if err == nil {
					nextBody, err = json.Marshal(stats)
					if err == nil {
						sum := sha256.Sum256(nextBody)
						nextETag = `"` + hex.EncodeToString(sum[:]) + `"`
					}
				}
				mu.Lock()
				body = nextBody
				etag = nextETag
				refreshed = time.Now()
				curBody, curETag = body, etag
				mu.Unlock()
			}
			refreshMu.Unlock()
		}
		if curBody == nil {
			http.Error(w, "telemetry unavailable", 503)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=60, must-revalidate")
		w.Header().Set("ETag", curETag)
		if r.Header.Get("If-None-Match") == curETag {
			w.WriteHeader(304)
			return
		}
		_, _ = w.Write(curBody)
	})
}
