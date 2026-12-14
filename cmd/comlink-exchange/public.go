package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/WillBeebe/comlink/internal/admission"
	"github.com/WillBeebe/comlink/internal/authority"
	"github.com/WillBeebe/comlink/internal/exchange"
	"github.com/WillBeebe/comlink/internal/handset"
	"github.com/WillBeebe/comlink/internal/hottls"
	"github.com/WillBeebe/comlink/internal/ownership"
	"github.com/WillBeebe/nexum/v3/circuit"
)

func activatePublicOwner(ctx context.Context, fences *ownership.Fences, partition, owner string, force bool, drop func(context.Context) error) error {
	if owner == "" {
		return errors.New("public issuer prefix required for ownership")
	}
	stored, ok := fences.Stored(partition)
	if !force && ok {
		return nil
	}
	epoch := int64(1)
	if ok {
		epoch = stored.Epoch + 1
	}
	return fences.Activate(ctx, ownership.Route{Partition: partition, Owner: owner, Epoch: epoch}, drop)
}

func publicRun(args []string) error {
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	reserved := fs.Bool("reserved-numbers", false, "designate this authority as owner of protected mother prefixes (retain after activation)")
	number := fs.String("number", "", "reserved canonical number to bind permanently")
	ownerFile := fs.String("owner-public", "", "public endpoint key JSON for reservation")
	issuerFile := fs.String("issuer-file", "", "private public-service issuer key; never use the private pilot issuer")
	prefix := fs.String("prefix", "", "eight base36 characters for this issuer")
	audience := fs.String("audience", "", "canonical HTTPS /mcp resource")
	state := fs.String("state", "", "private local admission directory")
	maxSubscribers := fs.Int("max-subscribers", 5000, "hard durable subscriber cap, including revoked identities")
	paused := fs.Bool("enrollment-paused", false, "refuse new subscribers while allowing existing access and revocation")
	listen := fs.String("listen", "127.0.0.1:7445", "MCP listen address")
	switchPath := fs.String("switch", "", "compiled OTP switch escript")
	cert := fs.String("tls-cert", "", "TLS certificate PEM")
	key := fs.String("tls-key", "", "TLS private key PEM")
	file := fs.String("file", "", "private endpoint profile")
	roots := fs.String("roots", "", "pinned public roots JSON")
	endpoint := fs.String("endpoint", "", "canonical API /mcp URL")
	ca := fs.String("ca", "", "additional trusted CA PEM")
	activate := fs.Bool("activate", false, "establish the next public ownership epoch and drop live calls")
	policyFile := fs.String("policy", "", "owner call-policy JSON file")
	subscriber := fs.String("subscriber", "", "subscriber ID to suspend")
	statsOrigins := fs.String("stats-origins", "", "comma-separated browser origins allowed to read GET /stats cross-origin (overrides COMLINK_STATS_ORIGINS)")
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected arguments")
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if args[0] == "policy" || args[0] == "revoke" || args[0] == "suspend" {
		var cfg handset.Config
		var err error
		if args[0] == "suspend" {
			if err = privateRead(*issuerFile, &cfg.Identity); err != nil {
				return err
			}
			raw, e := os.ReadFile(*roots)
			if e != nil || json.Unmarshal(raw, &cfg.Roots) != nil {
				return errors.New("pinned roots required")
			}
		} else {
			if _, err = os.Stat(*file); err != nil {
				return err
			}
			cfg, err = handset.PublicProfile(*file, *roots, *endpoint)
			if err != nil {
				return err
			}
			*subscriber = cfg.SubscriberID
			if *subscriber == "" {
				return errors.New("enroll this endpoint first")
			}
		}
		var policy *admission.CallPolicy
		if args[0] == "policy" {
			var p admission.CallPolicy
			raw, e := os.ReadFile(*policyFile)
			if e != nil || len(raw) > 40000 || json.Unmarshal(raw, &p) != nil || !p.Valid() {
				return errors.New("valid owner policy JSON required")
			}
			policy = &p
		}
		out, err := handset.EnrollmentOperation(ctx, cfg, *endpoint, *ca, args[0], *subscriber, policy)
		if err != nil {
			return err
		}
		return emit(map[string]any{"subscriber_id": out.SubscriberID, "number": out.Credential.Number, "policy": out.Policy, "revoked": out.Revoked, "reconnect_required": true})
	}
	limits, err := exchange.PublicRateLimitsFromEnv(os.Getenv)
	if err != nil {
		return err
	}
	if *statsOrigins != "" {
		origins, err := exchange.ParseStatsOrigins(*statsOrigins)
		if err != nil {
			return err
		}
		limits.StatsOrigins = origins
	}
	var issuer circuit.Identity
	if err := privateRead(*issuerFile, &issuer); err != nil {
		return err
	}
	if *state == "" {
		return errors.New("--state required")
	}
	authority, err := authority.Open(*state, authority.Config{Issuer: issuer, Prefix: *prefix, Audience: *audience, MaxSubscribers: *maxSubscribers, EnrollmentPaused: *paused, ReservedNumbers: *reserved}, args[0] == "public-init")
	if err != nil {
		return err
	}
	defer authority.Close()
	if args[0] == "public-init" {
		return emit(authority.Roots())
	}
	if args[0] == "reserve-number" {
		var owner circuit.Public
		raw, e := os.ReadFile(*ownerFile)
		if e != nil || len(raw) > 4096 || json.Unmarshal(raw, &owner) != nil {
			return errors.New("valid public endpoint key required")
		}
		if e = authority.Reserve(ctx, *number, owner); e != nil {
			return e
		}
		return emit(map[string]any{"number": *number, "owner_id": owner.ID(), "reserved": true, "roots": authority.Roots()})
	}
	host, _, err := net.SplitHostPort(*listen)
	if err != nil {
		return err
	}
	if (!net.ParseIP(host).IsLoopback() && (*cert == "" || *key == "")) || ((*cert == "") != (*key == "")) {
		return errors.New("both TLS files required outside loopback")
	}
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	gateway, err := exchange.New(ctx, *switchPath, executable, authority.Roots())
	if err != nil {
		return err
	}
	defer gateway.Close()
	listener, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	defer listener.Close()
	if *cert != "" {
		resource, _ := url.Parse(*audience)
		reloader, e := hottls.New(*cert, *key, resource.Hostname())
		if e != nil {
			return e
		}
		listener = tls.NewListener(listener, &tls.Config{GetCertificate: reloader.GetCertificate, MinVersion: tls.VersionTLS13})
		reload := make(chan os.Signal, 1)
		signal.Notify(reload, syscall.SIGHUP)
		defer signal.Stop(reload)
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case <-reload:
					if reloader.Reload() != nil {
						fmt.Fprintln(os.Stderr, "TLS reload refused; retaining last valid certificate")
					} else {
						fmt.Fprintln(os.Stderr, "TLS certificate reloaded")
					}
				}
			}
		}()
	}

	handler, err := gateway.PublicHandlerWithLimits(authority, limits)
	if err != nil {
		return err
	}
	ownerDir := filepath.Join(*state, "ownership")
	if err = os.MkdirAll(ownerDir, 0700); err != nil {
		return err
	}
	if err = os.Chmod(ownerDir, 0700); err != nil {
		return err
	}
	fences, err := ownership.Open(ownerDir, 16, 128)
	if err != nil {
		return err
	}
	defer fences.Close()
	const publicPartition = "public"
	gateway.BindOwnership(fences, publicPartition, *prefix)
	if err = activatePublicOwner(ctx, fences, publicPartition, *prefix, *activate, func(ctx context.Context) error {
		return gateway.DropLive(ctx)
	}); err != nil {
		return err
	}
	server := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 8192}
	if err = emit(map[string]string{"status": "listening", "mcp": *audience}); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	select {
	case <-ctx.Done():
		drainCtx, drainCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer drainCancel()
		if err = server.Shutdown(drainCtx); err != nil {
			_ = server.Close()
			return err
		}
		return nil
	case <-gateway.Bridge.Done():
		_ = server.Close()
		return errors.New("OTP switch stopped; circuits dropped")
	case err = <-done:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}
