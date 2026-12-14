package main

import (
	"context"
	"errors"
	"flag"
	"os"
	"os/signal"
	"syscall"

	"github.com/WillBeebe/comlink/internal/admission"
	"github.com/WillBeebe/comlink/internal/handset"
	"github.com/WillBeebe/comlink/internal/mothers"
)

func motherRun(args []string) error {
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	file := fs.String("file", "", "private endpoint profile (never issuer keys)")
	roots := fs.String("roots", "", "pinned public roots JSON")
	endpoint := fs.String("endpoint", "", "canonical HTTPS /mcp resource")
	number := fs.String("number", "", "exact reserved number")
	state := fs.String("state", "", "private retained aggregate quota directory")
	ca := fs.String("ca", "", "additional trusted CA PEM")
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected arguments")
	}
	if args[0] == "mother-quota-init" {
		q, err := mothers.OpenQuota(*state, true)
		if err != nil {
			return err
		}
		return q.Close()
	}
	if !admission.IsReserved(*number) {
		return errors.New("exact protected number required")
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	switch args[0] {
	case "mother-profile":
		cfg, err := handset.PublicProfile(*file, *roots, *endpoint)
		if err != nil {
			return err
		}
		public, err := cfg.Identity.Public()
		if err != nil {
			return err
		}
		return emit(public)
	case "mother-enroll":
		if _, err := mothers.ReadExistingProfile(*file); err != nil {
			return err
		}
		cfg, _, err := handset.EnrollExpected(ctx, *file, *roots, *endpoint, *ca, *number)
		if err != nil {
			return err
		}
		policy := admission.CallPolicy{Incoming: true, AllowUnknown: true}
		if _, err = handset.EnrollmentOperation(ctx, cfg, *endpoint, *ca, "policy", cfg.SubscriberID, &policy); err != nil {
			return err
		}
		return emit(map[string]any{"number": cfg.Credential.Number, "incoming": true, "daily_replies": mothers.DailyReplies})
	case "mother-serve":
		q, err := mothers.OpenQuota(*state, false)
		if err != nil {
			return err
		}
		defer q.Close()
		err = mothers.Run(ctx, *file, *roots, *endpoint, *ca, *number, q)
		if ctx.Err() != nil {
			return nil
		}
		return err
	}
	return errors.New("unknown mother operation")
}
