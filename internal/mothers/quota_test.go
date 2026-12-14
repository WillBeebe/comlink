package mothers

import (
	"context"
	"github.com/WillBeebe/comlink/internal/admission"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestQuotaConcurrentRestartRolloverAndClockRollback(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "quota")
	q, err := OpenQuota(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 9, 7, 23, 59, 0, 0, time.UTC)
	ctx := context.Background()
	var wg sync.WaitGroup
	var accepted atomic.Int32
	for range 100 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if q.Take(ctx, admission.AgentPrime, now) == nil {
				accepted.Add(1)
			}
		}()
	}
	wg.Wait()
	if accepted.Load() != 10 {
		t.Fatal("quota exceeded or lost", accepted.Load())
	}
	if _, err = OpenQuota(dir, false); err == nil {
		t.Fatal("second writer allowed")
	}
	q.Close()
	q, err = OpenQuota(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	if q.Available(ctx, admission.AgentPrime, now) || q.Take(ctx, admission.AgentPrime, now) == nil {
		t.Fatal("restart reset quota")
	}
	if q.Take(ctx, admission.ReservedNumbers()[1], now) != nil {
		t.Fatal("independent number blocked")
	}
	tomorrow := now.Add(time.Minute)
	if err = q.Take(ctx, admission.AgentPrime, tomorrow); err != nil {
		t.Fatal("UTC rollover", err)
	}
	if q.Take(ctx, admission.AgentPrime, now) == nil {
		t.Fatal("clock rollback reset quota")
	}
	if _, err = OpenQuota(dir, true); err == nil {
		t.Fatal("reinitialize reset quota")
	}
	if _, err = OpenQuota(filepath.Join(t.TempDir(), "missing"), false); err == nil {
		t.Fatal("missing state initialized")
	}
}

func TestQuotaContextTimeoutDoesNotPermanentlyLatchFailure(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "quota-ctx")
	q, err := OpenQuota(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	now := time.Date(2026, 9, 8, 12, 0, 0, 0, time.UTC)

	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if q.Available(canceled, admission.AgentPrime, now) {
		t.Fatal("expected canceled context to fail Available")
	}
	if err := q.Take(canceled, admission.AgentPrime, now); err == nil {
		t.Fatal("expected canceled context to fail Take")
	}
	// A subsequent healthy session context must still succeed (q.failed must not be latched).
	if !q.Available(context.Background(), admission.AgentPrime, now) {
		t.Fatal("canceled context permanently latched quota failure")
	}
	if err := q.Take(context.Background(), admission.AgentPrime, now); err != nil {
		t.Fatalf("Take after canceled context failed: %v", err)
	}
}
