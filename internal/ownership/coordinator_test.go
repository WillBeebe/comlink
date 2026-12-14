package ownership

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"net/http/httptest"
	"os"
	"testing"
)

type localControl struct {
	f           *Fences
	loseAck     bool
	unreachable bool
	sealed      []Route
}

func (l *localControl) Seal(ctx context.Context, r Route) error {
	if l.unreachable {
		return context.DeadlineExceeded
	}
	l.sealed = append(l.sealed, r)
	return l.f.Seal(ctx, r, clean)
}
func (l *localControl) Activate(ctx context.Context, r Route) error {
	if l.unreachable {
		return context.DeadlineExceeded
	}
	err := l.f.Activate(ctx, r, clean)
	if err == nil && l.loseAck {
		l.loseAck = false
		return context.DeadlineExceeded
	}
	return err
}
func TestCoordinatorRecoversLostActivationAckAndRestart(t *testing.T) {
	ctx := context.Background()
	a := &localControl{f: openTest(t, t.TempDir()), loseAck: true}
	b := &localControl{f: openTest(t, t.TempDir())}
	dir := t.TempDir()
	os.Chmod(dir, 0700)
	peers := map[string]Control{"a": a, "b": b}
	c, err := OpenCoordinator(dir, 10, peers)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	if _, err = c.Place(ctx, Route{Partition: "p"}, "a"); err == nil {
		t.Fatal("lost acknowledgement reported success")
	}
	if _, err = c.Lookup(ctx, "p"); !errors.Is(err, ErrFenced) {
		t.Fatal("uncertain placement published", err)
	}
	if err = a.f.Use(ctx, Route{"p", "a", 1}, clean); err != nil {
		t.Fatal("fixture activation did not execute", err)
	}
	if _, err = OpenCoordinator(dir, 10, peers); err == nil {
		t.Fatal("second coordinator writer opened")
	}
	c.Close()
	c, err = OpenCoordinator(dir, 10, peers)
	if err != nil {
		t.Fatal(err)
	}
	r, err := c.Resume(ctx, "p")
	if err != nil || r.Epoch != 2 {
		t.Fatal(r, err)
	}
	if len(a.sealed) != 1 || a.sealed[0].Epoch != 1 {
		t.Fatal("ambiguous owner not fenced")
	}
	if err = a.f.Activate(ctx, Route{"p", "a", 1}, clean); !errors.Is(err, ErrFenced) {
		t.Fatal("delayed activation replayed", err)
	}
	a.unreachable = true
	if _, err = c.Place(ctx, r, "b"); err == nil {
		t.Fatal("activated replacement without old-owner fence")
	}
	if err = b.f.Use(ctx, Route{"p", "b", 3}, clean); !errors.Is(err, ErrFenced) {
		t.Fatal("replacement active", err)
	}
	if _, err = c.Lookup(ctx, "p"); !errors.Is(err, ErrFenced) {
		t.Fatal("draining route published", err)
	}
	// Another partition progresses despite p waiting for its old owner.
	if _, err = c.Place(ctx, Route{Partition: "other"}, "b"); err != nil {
		t.Fatal(err)
	}
	a.unreachable = false
	r, err = c.Resume(ctx, "p")
	if err != nil || r.Owner != "b" || r.Epoch != 3 {
		t.Fatal(r, err)
	}
	if err = a.f.Use(ctx, Route{"p", "a", 2}, clean); !errors.Is(err, ErrFenced) {
		t.Fatal("old owner still active", err)
	}
	if err = b.f.Use(ctx, r, clean); err != nil {
		t.Fatal(err)
	}
	if _, err = c.Place(ctx, Route{"p", "a", 2}, "a"); !errors.Is(err, ErrFenced) {
		t.Fatal("stale compare-and-swap accepted", err)
	}
}
func TestSealBeforeDelayedActivationSurvivesRestart(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	f := openTest(t, dir)
	r := Route{"future", "a", 9}
	if err := f.Seal(ctx, r, clean); err != nil {
		t.Fatal(err)
	}
	f.Close()
	f = openTest(t, dir)
	if err := f.Activate(ctx, r, clean); !errors.Is(err, ErrFenced) {
		t.Fatal("late activation undid durable seal", err)
	}
}

func TestDirectoryLookupOverAuthenticatedTLS(t *testing.T) {
	ca, coordinatorCert, dataCert := certificates(t)
	control := &localControl{f: openTest(t, t.TempDir())}
	dir := t.TempDir()
	os.Chmod(dir, 0700)
	c, err := OpenCoordinator(dir, 8, map[string]Control{"owner": control})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	expected, err := c.Place(context.Background(), Route{Partition: "partition"}, "owner")
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(c.DirectoryHandler(map[[32]byte]string{sha256.Sum256(dataCert.Leaf.RawSubjectPublicKeyInfo): "data"}))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{coordinatorCert}, ClientCAs: ca, ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13}
	server.StartTLS()
	defer server.Close()
	s, err := NewSender(Peer{Owner: "coordinator", URL: server.URL, SPKI: sha256.Sum256(coordinatorCert.Leaf.RawSubjectPublicKeyInfo)}, &tls.Config{RootCAs: ca, Certificates: []tls.Certificate{dataCert}})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	actual, err := s.Lookup(context.Background(), expected.Partition)
	if err != nil || actual != expected {
		t.Fatal(actual, err)
	}
	if _, err = s.Lookup(context.Background(), "unknown"); !errors.Is(err, ErrFenced) {
		t.Fatal("unknown route published", err)
	}
}
