package authority

import (
	"context"
	"github.com/WillBeebe/nexum/v3/circuit"
	"sync"
	"testing"
	"time"
)

func TestStatsDurabilityAndEnrollment(t *testing.T) {
	a, cfg, dir := fixture(t)
	ctx := context.Background()
	initial, err := a.Stats(ctx)
	if err != nil || initial.MessagesAccepted != "0" || initial.NumbersRegistered != "0" {
		t.Fatalf("initial: %+v %v", initial, err)
	}
	owner, _ := circuit.NewIdentity()
	enrolled, err := complete(t, a, owner, "enroll", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = complete(t, a, owner, "enroll", "", nil); err != nil {
		t.Fatal(err)
	}
	if _, err = complete(t, a, owner, "revoke", enrolled.SubscriberID, nil); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 30; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := a.CountAcceptedMessage(); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	before, err := a.Stats(ctx)
	if err != nil || before.MessagesAccepted != "30" || before.NumbersRegistered != "1" {
		t.Fatalf("before: %+v %v", before, err)
	}
	if err = a.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(dir, cfg, false)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	after, err := reopened.Stats(ctx)
	if err != nil || after.MessagesAccepted != before.MessagesAccepted || after.NumbersRegistered != before.NumbersRegistered || after.CountingSince != initial.CountingSince {
		t.Fatalf("restart: %+v %v", after, err)
	}
	var syncMode int
	if err = reopened.db.QueryRow("PRAGMA synchronous").Scan(&syncMode); err != nil || syncMode != 2 {
		t.Fatalf("not FULL: %d %v", syncMode, err)
	}
}

func TestStatsMigrationAndFailure(t *testing.T) {
	a, cfg, dir := fixture(t)
	if _, err := a.db.Exec("DROP TABLE comlink_public_stats; PRAGMA user_version=0"); err != nil {
		t.Fatal(err)
	}
	a.Close()
	a, err := Open(dir, cfg, false)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if _, err = a.Stats(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Exhaustion must fail, never promote the integer to an imprecise REAL.
	if _, err = a.db.Exec("UPDATE comlink_public_stats SET messages_accepted=9223372036854775807"); err != nil {
		t.Fatal(err)
	}
	if err = a.CountAcceptedMessage(); err == nil {
		t.Fatal("overflow accepted")
	}
	if _, err = a.Stats(context.Background()); err == nil {
		t.Fatal("fault exposed as valid count")
	}
	a.Close()
	reopened, err := Open(dir, cfg, false)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if _, err = reopened.Stats(context.Background()); err == nil {
		t.Fatal("persistent fault forgotten")
	}
}

func TestStatsMissingRowDoesNotReset(t *testing.T) {
	a, cfg, dir := fixture(t)
	if _, err := a.db.Exec("DELETE FROM comlink_public_stats"); err != nil {
		t.Fatal(err)
	}
	a.Close()
	if reopened, err := Open(dir, cfg, false); err == nil {
		reopened.Close()
		t.Fatal("missing durable counter silently reset")
	}
}

func BenchmarkAcceptedMessageCounter(b *testing.B) {
	issuer, _ := circuit.NewIdentity()
	cfg := Config{Issuer: issuer, Prefix: "comlink1", Audience: "https://api.example.invalid/mcp", MaxSubscribers: 20}
	a, err := Open(b.TempDir()+"/authority", cfg, true)
	if err != nil {
		b.Fatal(err)
	}
	defer a.Close()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := a.CountAcceptedMessage(); err != nil {
			b.Fatal(err)
		}
	}
}

func TestConcurrentCounterWaitsForDurableCommit(t *testing.T) {
	a, cfg, dir := fixture(t)
	// The authority has one SQLite connection. Holding it makes any premature
	// acknowledgement from an in-memory batch observable.
	tx, err := a.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	const callers = 2048
	start := make(chan struct{})
	results := make(chan error, callers)
	for range callers {
		go func() { <-start; results <- a.CountAcceptedMessage() }()
	}
	close(start)
	select {
	case err := <-results:
		t.Fatalf("counter replied before durable commit: %v", err)
	case <-time.After(30 * time.Millisecond):
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	for range callers {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(dir, cfg, false)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	stats, err := reopened.Stats(context.Background())
	if err != nil || stats.MessagesAccepted != "2048" {
		t.Fatalf("committed batch did not survive restart: %+v %v", stats, err)
	}
}
