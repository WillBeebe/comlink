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

type ControlRequest struct {
	Operation string `json:"operation"`
	Route     Route  `json:"route"`
}

// ControlHandler is private and accepts only the pinned coordinator identity,
// which is intentionally distinct from the data-plane peer allowlist.
func ControlHandler(owner string, f *Fences, coordinator [32]byte, discard func(context.Context, string) error) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		deny := func() { http.Error(w, "owner control refused", http.StatusConflict) }
		if q.Method != "POST" || q.URL.Path != "/owner/control" || q.URL.RawQuery != "" || f == nil || discard == nil || coordinator == ([32]byte{}) || q.TLS == nil || q.TLS.Version < tls.VersionTLS13 || len(q.TLS.VerifiedChains) == 0 || len(q.TLS.PeerCertificates) == 0 || sha256.Sum256(q.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo) != coordinator {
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
		var in ControlRequest
		if d.Decode(&in) != nil || d.Decode(new(any)) != io.EOF || in.Route.Owner != owner {
			deny()
			return
		}
		ctx, cancel := context.WithTimeout(q.Context(), 5*time.Second)
		defer cancel()
		cleanup := func(ctx context.Context) error { return discard(ctx, in.Route.Partition) }
		var err error
		switch in.Operation {
		case "seal":
			err = f.Seal(ctx, in.Route, cleanup)
		case "activate":
			err = f.Activate(ctx, in.Route, cleanup)
		default:
			deny()
			return
		}
		if err != nil {
			deny()
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
}
func (s *Sender) Seal(ctx context.Context, r Route) error     { return s.control(ctx, "seal", r) }
func (s *Sender) Activate(ctx context.Context, r Route) error { return s.control(ctx, "activate", r) }
func (s *Sender) control(ctx context.Context, op string, r Route) error {
	if !r.valid() || r.Owner != s.peer.Owner {
		return ErrFenced
	}
	return s.post(ctx, "/owner/control", ControlRequest{op, r})
}
