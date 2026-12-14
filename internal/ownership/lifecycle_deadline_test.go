package ownership

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestLifecycleRPCOutlastsMessageDeadline(t *testing.T) {
	ca, serverCert, clientCert := certificates(t)
	pin := sha256.Sum256(clientCert.Leaf.RawSubjectPublicKeyInfo)
	handler := privateHandler("/owner/fleet", map[[32]byte]string{pin: "operator"}, lifecycleTimeout, func(ctx context.Context, _ string, _ json.RawMessage) (any, error) {
		deadline, ok := ctx.Deadline()
		if !ok || time.Until(deadline) < 9*time.Minute {
			t.Error("lifecycle barrier inherited short deadline")
		}
		select {
		case <-time.After(5200 * time.Millisecond):
			return nil, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	})
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{Certificates: []tls.Certificate{serverCert}, ClientCAs: ca, ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13}
	server.StartTLS()
	defer server.Close()
	sender, err := NewSender(Peer{Owner: "coordinator", URL: server.URL, SPKI: sha256.Sum256(serverCert.Leaf.RawSubjectPublicKeyInfo)}, &tls.Config{RootCAs: ca, Certificates: []tls.Certificate{clientCert}, MinVersion: tls.VersionTLS13})
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	if err := sender.Fleet(context.Background(), "recover", "worker"); err != nil {
		t.Fatal(err)
	}
	if sender.client.Timeout != 5*time.Second || sender.client.Transport.(*http.Transport).ResponseHeaderTimeout != 5*time.Second {
		t.Fatal("lifecycle operation changed shared message timeout")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := sender.Fleet(ctx, "recover", "worker"); err == nil {
		t.Fatal("canceled lifecycle operation succeeded")
	}
}
