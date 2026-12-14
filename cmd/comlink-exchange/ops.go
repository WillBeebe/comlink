package main

import (
	"context"
	"errors"
	"flag"
	"time"

	"github.com/WillBeebe/comlink/internal/authority"
	"github.com/WillBeebe/comlink/internal/hottls"
)

func opsRun(args []string) error {
	switch args[0] {
	case "backup":
		fs := flag.NewFlagSet("backup", flag.ContinueOnError)
		state := fs.String("state", "", "stopped authority state directory containing admission.db and admission.lock")
		out := fs.String("out", "", "new non-existent directory for the RECOVERY_ONLY backup")
		timeout := fs.Duration("timeout", 30*time.Second, "backup operation deadline")
		if err := fs.Parse(args[1:]); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil
			}
			return err
		}
		if fs.NArg() != 0 {
			return errors.New("unexpected arguments")
		}
		ctx, cancel := context.WithTimeout(context.Background(), *timeout)
		defer cancel()
		manifest, err := authority.Backup(ctx, *state, *out)
		if err != nil {
			return err
		}
		return emit(manifest)

	case "backup-verify":
		fs := flag.NewFlagSet("backup-verify", flag.ContinueOnError)
		dir := fs.String("dir", "", "RECOVERY_ONLY backup directory to verify offline")
		timeout := fs.Duration("timeout", 30*time.Second, "verification deadline")
		if err := fs.Parse(args[1:]); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil
			}
			return err
		}
		if fs.NArg() != 0 {
			return errors.New("unexpected arguments")
		}
		ctx, cancel := context.WithTimeout(context.Background(), *timeout)
		defer cancel()
		manifest, err := authority.VerifyBackup(ctx, *dir)
		if err != nil {
			return err
		}
		return emit(map[string]any{"verified": true, "manifest": manifest})

	case "tls-publish":
		fs := flag.NewFlagSet("tls-publish", flag.ContinueOnError)
		cert := fs.String("cert", "", "source fullchain certificate PEM")
		key := fs.String("key", "", "source private key PEM")
		host := fs.String("host", "", "required certificate DNS hostname")
		state := fs.String("state", "", "TLS state directory holding generations/ and current symlink")
		ca := fs.String("ca", "", "optional CA bundle PEM (defaults to system roots)")
		minDays := fs.Int("min-days", 7, "minimum remaining certificate validity in days")
		reloadPID := fs.Int("reload-pid", 0, "optional process ID to signal with SIGHUP after atomic swap")
		reloadUnit := fs.String("reload-unit", "", "optional systemd .service unit to signal with SIGHUP after atomic swap")
		if err := fs.Parse(args[1:]); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil
			}
			return err
		}
		if fs.NArg() != 0 {
			return errors.New("unexpected arguments")
		}
		res, err := hottls.Publish(hottls.PublishOptions{
			CertFile:     *cert,
			KeyFile:      *key,
			ServerName:   *host,
			StateDir:     *state,
			CAFile:       *ca,
			MinValidDays: *minDays,
			ReloadPID:    *reloadPID,
			ReloadUnit:   *reloadUnit,
		})
		if err != nil {
			return err
		}
		return emit(res)
	default:
		return errors.New("unknown ops subcommand")
	}
}
