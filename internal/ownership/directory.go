package ownership

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"time"
)

// DirectoryHandler exposes read-only placement to authenticated data owners.
// Placement mutations remain on the trusted coordinator administration API.
func (c *Coordinator) DirectoryHandler(peers map[[32]byte]string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		deny := func() { http.Error(w, "owner route unavailable", http.StatusConflict) }
		if q.Method != "POST" || q.URL.Path != "/owner/lookup" || q.URL.RawQuery != "" || q.TLS == nil || q.TLS.Version < tls.VersionTLS13 || len(q.TLS.VerifiedChains) == 0 || len(q.TLS.PeerCertificates) == 0 {
			deny()
			return
		}
		if _, ok := peers[sha256.Sum256(q.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo)]; !ok {
			deny()
			return
		}
		if http.NewResponseController(w).SetReadDeadline(time.Now().Add(5*time.Second)) != nil {
			deny()
			return
		}
		q.Body = http.MaxBytesReader(w, q.Body, 4096)
		defer q.Body.Close()
		d := json.NewDecoder(q.Body)
		d.DisallowUnknownFields()
		var in struct {
			Partition string `json:"partition"`
		}
		if d.Decode(&in) != nil || d.Decode(new(any)) != io.EOF {
			deny()
			return
		}
		route, err := c.Lookup(q.Context(), in.Partition)
		if err != nil {
			deny()
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(route)
	})
}
func (s *Sender) Lookup(ctx context.Context, partition string) (Route, error) {
	if !validID.MatchString(partition) {
		return Route{}, ErrFenced
	}
	var route Route
	if err := s.rpc(ctx, "/owner/lookup", struct {
		Partition string `json:"partition"`
	}{partition}, &route); err != nil {
		return Route{}, err
	}
	if !route.valid() || route.Partition != partition {
		return Route{}, ErrFenced
	}
	return route, nil
}
