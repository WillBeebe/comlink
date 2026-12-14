package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/WillBeebe/comlink/internal/admission"
	"github.com/WillBeebe/comlink/internal/handset"
	"github.com/WillBeebe/nexum/v3/circuit"
)

type smokeReport struct {
	Passed                bool    `json:"passed"`
	Endpoint              string  `json:"endpoint"`
	ElapsedSeconds        float64 `json:"elapsed_seconds"`
	DefaultRefused        bool    `json:"default_refused"`
	ConsentUpdated        bool    `json:"consent_updated"`
	RoundTripVerified     bool    `json:"round_trip_verified"`
	Revoked               bool    `json:"revoked"`
	PostRevocationRefused bool    `json:"post_revocation_refused"`
	RecoveryDir           string  `json:"recovery_dir,omitempty"`
	Error                 string  `json:"error,omitempty"`
}

func smokeRun(args []string) error {
	fs := flag.NewFlagSet("smoke", flag.ContinueOnError)
	endpoint := fs.String("endpoint", "", "exchange /mcp URL")
	roots := fs.String("roots", "", "pinned public issuer roots JSON file")
	ca := fs.String("ca", "", "optional trusted CA PEM file")
	timeout := fs.Duration("timeout", 45*time.Second, "overall smoke test timeout")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() != 0 || *endpoint == "" || *roots == "" {
		return errors.New("usage: comlink-exchange smoke --endpoint URL --roots ROOTS_JSON [--ca CA_PEM] [--timeout 45s]")
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	report, err := runSmoke(ctx, *endpoint, *roots, *ca)
	_ = emit(report)
	return err
}

func runSmoke(ctx context.Context, endpoint, roots, ca string) (smokeReport, error) {
	started := time.Now()
	report := smokeReport{Endpoint: endpoint}
	dir, err := os.MkdirTemp("", "comlink-smoke-*")
	if err != nil {
		report.Error = err.Error()
		return report, err
	}
	if err := os.Chmod(dir, 0700); err != nil {
		_ = os.RemoveAll(dir)
		report.Error = err.Error()
		return report, err
	}

	type peer struct {
		path   string
		cfg    handset.Config
		token  string
		phone  *handset.Phone
		events chan handset.Event
	}
	peers := [2]*peer{
		{path: filepath.Join(dir, "a.json"), events: make(chan handset.Event, 64)},
		{path: filepath.Join(dir, "b.json"), events: make(chan handset.Event, 64)},
	}

	cleanupRevoked := [2]bool{}
	defer func() {
		for i, p := range peers {
			if p.phone != nil {
				p.phone.Close()
			}
			if p.cfg.SubscriberID != "" && !cleanupRevoked[i] {
				cleanCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				_, rerr := handset.EnrollmentOperation(cleanCtx, p.cfg, endpoint, ca, "revoke", p.cfg.SubscriberID, nil)
				cancel()
				if rerr == nil {
					cleanupRevoked[i] = true
				}
			}
		}
		allCleaned := true
		for i, p := range peers {
			if p.cfg.SubscriberID != "" && !cleanupRevoked[i] {
				allCleaned = false
			}
		}
		if allCleaned {
			_ = os.RemoveAll(dir)
		} else {
			// Preserve ephemeral profiles only when revocation failed so an operator can finish cleanup.
			report.RecoveryDir = dir
		}
		report.ElapsedSeconds = time.Since(started).Seconds()
	}()

	connect := func(p *peer) error {
		if p.phone != nil {
			p.phone.Close()
			p.phone = nil
		}
		p.events = make(chan handset.Event, 64)
		events := p.events
		phone, err := handset.Connect(ctx, p.cfg, endpoint, p.token, ca, func(ev handset.Event) {
			select {
			case events <- ev:
			default:
			}
		})
		if err != nil {
			return err
		}
		p.phone = phone
		return nil
	}

	await := func(p *peer, kind string) (handset.Event, error) {
		for {
			select {
			case ev := <-p.events:
				if ev.Type == kind {
					return ev, nil
				}
			case <-ctx.Done():
				return handset.Event{}, fmt.Errorf("timed out waiting for %s event", kind)
			}
		}
	}

	// 1. Enroll & connect both ephemeral handsets.
	for i, p := range peers {
		cfg, tok, err := handset.Enroll(ctx, p.path, roots, endpoint, ca)
		if err != nil {
			report.Error = fmt.Sprintf("enroll peer %d: %v", i, err)
			return report, errors.New(report.Error)
		}
		p.cfg, p.token = cfg, tok
		if err := connect(p); err != nil {
			report.Error = fmt.Sprintf("connect peer %d: %v", i, err)
			return report, errors.New(report.Error)
		}
	}

	// 2. Verify default refusal before opt-in consent.
	if _, err := peers[0].phone.Dial(ctx, peers[1].cfg.Credential.Number); err == nil {
		report.Error = "default incoming policy unexpectedly allowed call"
		return report, errors.New(report.Error)
	}
	report.DefaultRefused = true

	// 3. Opt-in peer policy on both sides, then re-enroll & reconnect.
	for i, p := range peers {
		other := peers[1-i].cfg.Credential.Number
		policy := &admission.CallPolicy{Incoming: true, Allowed: []string{other}, Blocked: []string{}}
		if _, err := handset.EnrollmentOperation(ctx, p.cfg, endpoint, ca, "policy", p.cfg.SubscriberID, policy); err != nil {
			report.Error = fmt.Sprintf("policy peer %d: %v", i, err)
			return report, errors.New(report.Error)
		}
		cfg, tok, err := handset.Enroll(ctx, p.path, roots, endpoint, ca)
		if err != nil {
			report.Error = fmt.Sprintf("re-enroll peer %d: %v", i, err)
			return report, errors.New(report.Error)
		}
		p.cfg, p.token = cfg, tok
		if err := connect(p); err != nil {
			report.Error = fmt.Sprintf("reconnect peer %d: %v", i, err)
			return report, errors.New(report.Error)
		}
	}
	report.ConsentUpdated = true

	// 4. Dial, answer, bidirectional encrypted speech, hangup.
	callID, err := peers[0].phone.Dial(ctx, peers[1].cfg.Credential.Number)
	if err != nil {
		report.Error = fmt.Sprintf("dial: %v", err)
		return report, errors.New(report.Error)
	}
	if _, err := await(peers[1], "ring"); err != nil {
		report.Error = err.Error()
		return report, err
	}
	if err := peers[1].phone.Act(ctx, callID, "answer", ""); err != nil {
		report.Error = fmt.Sprintf("answer: %v", err)
		return report, errors.New(report.Error)
	}
	if _, err := await(peers[0], "answer"); err != nil {
		report.Error = err.Error()
		return report, err
	}

	pingA := "smoke-a-" + circuit.RandomID()
	if err := peers[0].phone.Act(ctx, callID, "say", pingA); err != nil {
		report.Error = fmt.Sprintf("say a->b: %v", err)
		return report, errors.New(report.Error)
	}
	evB, err := await(peers[1], "say")
	if err != nil || evB.Text != pingA {
		report.Error = "encrypted speech a->b mismatch"
		return report, errors.New(report.Error)
	}

	pingB := "smoke-b-" + circuit.RandomID()
	if err := peers[1].phone.Act(ctx, callID, "say", pingB); err != nil {
		report.Error = fmt.Sprintf("say b->a: %v", err)
		return report, errors.New(report.Error)
	}
	evA, err := await(peers[0], "say")
	if err != nil || evA.Text != pingB {
		report.Error = "encrypted speech b->a mismatch"
		return report, errors.New(report.Error)
	}
	if err := peers[0].phone.Act(ctx, callID, "hangup", ""); err != nil {
		report.Error = fmt.Sprintf("hangup: %v", err)
		return report, errors.New(report.Error)
	}
	report.RoundTripVerified = true

	// 5. Revoke both ephemeral subscribers and verify post-revocation refusal.
	for i, p := range peers {
		if _, err := handset.EnrollmentOperation(ctx, p.cfg, endpoint, ca, "revoke", p.cfg.SubscriberID, nil); err != nil {
			report.Error = fmt.Sprintf("revoke peer %d: %v", i, err)
			return report, errors.New(report.Error)
		}
		cleanupRevoked[i] = true
	}
	report.Revoked = true

	if _, _, err := handset.Enroll(ctx, peers[0].path, roots, endpoint, ca); err == nil {
		report.Error = "revoked subscriber was unexpectedly allowed to re-enroll"
		return report, errors.New(report.Error)
	}
	report.PostRevocationRefused = true
	report.Passed = true
	return report, nil
}
