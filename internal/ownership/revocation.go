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

// RevocationHandler authenticates the home owner, which may only advance its
// own identity floors. Keep this listener private and distinct from public MCP.
func (a *Authorizations) RevocationHandler(peers map[[32]byte]string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		deny := func() { http.Error(w, "owner invalidation refused", http.StatusConflict) }
		if q.Method != "POST" || q.URL.Path != "/owner/invalidate" || q.URL.RawQuery != "" || q.TLS == nil || q.TLS.Version < tls.VersionTLS13 || len(q.TLS.VerifiedChains) == 0 || len(q.TLS.PeerCertificates) == 0 {
			deny()
			return
		}
		owner, ok := peers[sha256.Sum256(q.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo)]
		if !ok {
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
		var in Invalidation
		if d.Decode(&in) != nil || d.Decode(new(any)) != io.EOF || in.Owner != owner {
			deny()
			return
		}
		ctx, cancel := context.WithTimeout(q.Context(), 5*time.Second)
		defer cancel()
		if a.Invalidate(ctx, in) != nil {
			deny()
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
}
func (s *Sender) Invalidate(ctx context.Context, in Invalidation) error {
	return s.post(ctx, "/owner/invalidate", in)
}

func (s *Sender) Closed(ctx context.Context, in Closure) error {
	return s.post(ctx, "/owner/closed", in)
}
