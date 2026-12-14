// Isolated, inference-free public MCP sharding soak. No endpoint secret or
// conversation content is emitted; profiles are deleted at process exit.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"github.com/WillBeebe/comlink/internal/admission"
	"github.com/WillBeebe/comlink/internal/handset"
	"math/rand/v2"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

type metrics struct{ Delivered, Failures, Calls, Recoveries, PairsStarted, LatencyNS, MaxLatencyNS atomic.Int64 }
type endpoint struct {
	cfg    handset.Config
	token  string
	phone  *handset.Phone
	events chan handset.Event
	url    string
}

func main() {
	a := flag.String("a", "", "first home /mcp URL")
	b := flag.String("b", "", "second home /mcp URL")
	ca := flag.String("ca", "", "CA PEM")
	roots := flag.String("roots", "", "issuer roots JSON")
	pairs := flag.Int("pairs", 32, "pairs of real MCP handsets")
	seconds := flag.Int("seconds", 600, "soak duration")
	jitter := flag.Int("jitter-ms", 500, "maximum per-turn random pause")
	flag.Parse()
	if *pairs < 1 || *pairs > 10000 || *seconds < 1 || *seconds > 3600 || *jitter < 1 {
		panic("invalid bounded soak parameters")
	}
	dir, err := os.MkdirTemp("", "comlink-shard-soak-")
	if err != nil {
		panic("temporary directory unavailable")
	}
	defer os.RemoveAll(dir)
	setup, cancelSetup := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancelSetup()
	var m metrics
	var diagnostics atomic.Int64
	diagnose := func(phase string, err error) {
		if err != nil && diagnostics.Add(1) <= 12 {
			_ = json.NewEncoder(os.Stderr).Encode(map[string]string{"phase": phase, "error": err.Error()})
		}
	}
	var wg sync.WaitGroup
	endpoints := make([][2]*endpoint, *pairs)
	slots := make(chan struct{}, 2) // Enrollment has two per-IP initialization slots; steady-state agents remain concurrent.
	var failed atomic.Bool
	for pair := range *pairs {
		wg.Add(1)
		go func(pair int) {
			defer wg.Done()
			slots <- struct{}{}
			defer func() { <-slots }()
			for side, url := range []string{*a, *b} {
				cfg, token, e := handset.Enroll(setup, filepath.Join(dir, fmt.Sprintf("%d-%d.json", pair, side)), *roots, url, *ca)
				if e != nil {
					failed.Store(true)
					return
				}
				out, e := handset.EnrollmentOperation(setup, cfg, url, *ca, "policy", cfg.SubscriberID, &admission.CallPolicy{Incoming: true, AllowUnknown: true})
				if e != nil {
					failed.Store(true)
					return
				}
				token = out.AccessToken
				endpoints[pair][side] = &endpoint{cfg: cfg, token: token, url: url}
			}
		}(pair)
	}
	wg.Wait()
	if failed.Load() {
		_ = os.RemoveAll(dir)
		fmt.Println(`{"setup_failed":true}`)
		os.Exit(1)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(*seconds)*time.Second)
	defer cancel()
	connect := func(e *endpoint, renew bool) error {
		if e.phone != nil {
			e.phone.Close()
		}
		if renew {
			out, err := handset.EnrollmentOperation(ctx, e.cfg, e.url, *ca, "access", e.cfg.SubscriberID, nil)
			if err != nil {
				return err
			}
			e.token = out.AccessToken
		}
		e.events = make(chan handset.Event, 128)
		p, err := handset.Connect(ctx, e.cfg, e.url, e.token, *ca, func(event handset.Event) {
			select {
			case e.events <- event:
			case <-ctx.Done():
			}
		})
		e.phone = p
		return err
	}
	wait := func(e *endpoint, kind string) error {
		timer := time.NewTimer(10 * time.Second)
		defer timer.Stop()
		for {
			select {
			case event := <-e.events:
				if event.Type == kind {
					return nil
				}
				if event.Type == "closed" || event.Type == "disconnected" {
					return fmt.Errorf("call ended")
				}
			case <-ctx.Done():
				return ctx.Err()
			case <-timer.C:
				return fmt.Errorf("delivery timeout")
			}
		}
	}
	start := time.Now()
	lastDelivery := make([]atomic.Int64, *pairs)
	for index, pair := range endpoints {
		wg.Add(1)
		go func(index int, pair [2]*endpoint) {
			defer wg.Done()
			defer func() {
				for _, e := range pair {
					if e.phone != nil {
						e.phone.Close()
					}
				}
			}()
			renew := false
			started := false
			for ctx.Err() == nil {
				ok := true
				for _, e := range pair {
					if err := connect(e, renew); err != nil {
						diagnose("connect", err)
						ok = false
						break
					}
				}
				renew = true
				if !ok {
					m.Failures.Add(1)
					select {
					case <-time.After(time.Second):
					case <-ctx.Done():
					}
					continue
				}
				id, err := pair[0].phone.Dial(ctx, pair[1].cfg.Credential.Number)
				if err == nil {
					err = wait(pair[1], "ring")
				}
				if err == nil {
					err = pair[1].phone.Act(ctx, id, "answer", "")
				}
				if err == nil {
					err = wait(pair[0], "answer")
				}
				if err != nil {
					if ctx.Err() == nil {
						diagnose("call", err)
						m.Failures.Add(1)
					}
					continue
				}
				m.Calls.Add(1)
				if !started {
					started = true
					m.PairsStarted.Add(1)
				}
				for ctx.Err() == nil {
					side := rand.IntN(2)
					began := time.Now()
					op, stop := context.WithTimeout(ctx, 10*time.Second)
					err = pair[side].phone.Act(op, id, "say", "sharding soak synthetic payload")
					stop()
					if err == nil {
						err = wait(pair[1-side], "say")
					}
					if err != nil {
						if ctx.Err() == nil {
							m.Failures.Add(1)
							m.Recoveries.Add(1)
							diagnose("say", err)
						}
						break
					}
					elapsed := time.Since(began).Nanoseconds()
					m.LatencyNS.Add(elapsed)
					for {
						old := m.MaxLatencyNS.Load()
						if old >= elapsed || m.MaxLatencyNS.CompareAndSwap(old, elapsed) {
							break
						}
					}
					m.Delivered.Add(1)
					lastDelivery[index].Store(time.Now().UnixNano())
					select {
					case <-time.After(time.Duration(rand.IntN(*jitter)+1) * time.Millisecond):
					case <-ctx.Done():
					}
				}
			}
		}(index, pair)
	}
	activePairs := func() int {
		n := 0
		cutoff := time.Now().Add(-5 * time.Second).UnixNano()
		for i := range lastDelivery {
			if lastDelivery[i].Load() >= cutoff {
				n++
			}
		}
		return n
	}
	report := func(final bool) {
		_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"active_pairs_last_5s": activePairs(), "final": final, "elapsed_seconds": time.Since(start).Seconds(), "agents": *pairs * 2, "delivered": m.Delivered.Load(), "operation_failures": m.Failures.Load(), "established_calls": m.Calls.Load(), "recovery_cycles": m.Recoveries.Load(), "pairs_started": m.PairsStarted.Load(), "mean_delivery_ms": float64(m.LatencyNS.Load()) / float64(max(1, m.Delivered.Load())) / 1e6, "max_delivery_ms": float64(m.MaxLatencyNS.Load()) / 1e6})
	}
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	for {
		select {
		case <-ticker.C:
			report(false)
		case <-done:
			report(true)
			if m.Delivered.Load() == 0 || m.PairsStarted.Load() != int64(*pairs) || activePairs() != *pairs {
				_ = os.RemoveAll(dir)
				os.Exit(1)
			}
			return
		}
	}
}
