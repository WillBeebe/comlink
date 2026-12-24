// comlink contains only endpoint operations; it cannot run an exchange.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/WillBeebe/comlink/admission"
	"github.com/WillBeebe/comlink/handset"
	"github.com/WillBeebe/comlink/internal/clientversion"
	"github.com/WillBeebe/comlink/internal/handsetmcp"
	"github.com/WillBeebe/comlink/internal/nexumtools"
)

var version = clientversion.Source

const endpointDefault = "https://api.comlink.fyi/mcp"
const rootsJSON = "{\"xqkio6o9\":\"rlSTpfAC2sR2AJLINTwTVchXuG+fynoIGPR/CvyAWBM=\"}\n"

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
func defaultMCPServeOptions(maxCalls int, local *handset.LocalConfig, height func() uint64, auth handset.TransportAuth) handsetmcp.ServeOptions {
	return handsetmcp.ServeOptions{
		Version:  version,
		MaxCalls: maxCalls,
		Local:    local,
		Auth:     auth,
		Packs:    []handsetmcp.ToolPack{nexumtools.New(height)},
	}
}

func emit(v any) error { return json.NewEncoder(os.Stdout).Encode(v) }
func privateDir(dir string) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	s, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !s.IsDir() || s.Mode().Perm()&0077 != 0 {
		return errors.New("state directory must be private (0700), without symlinks")
	}
	return nil
}
func run(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: comlink <version|setup|doctor|mcp|connect|forum|policy-show|policy|revoke>")
	}
	if args[0] == "connect" {
		return runConnect(args[1:])
	}
	if args[0] == "forum" {
		return runForum(args[1:])
	}
	if args[0] == "version" {
		return emit(clientversion.Current(version))
	}
	switch args[0] {
	case "setup", "doctor", "mcp", "policy-show", "policy", "revoke":
	default:
		return errors.New("unknown client command")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	state := filepath.Join(home, ".local", "share", "comlink")
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	dir := fs.String("state", state, "private state directory")
	file := fs.String("file", "", "existing handset profile path")
	roots := fs.String("roots", "", "pinned public issuer roots path")
	endpoint := fs.String("endpoint", endpointDefault, "HTTPS MCP resource")
	audienceFlag := fs.String("audience", strings.TrimSpace(os.Getenv("COMLINK_AUDIENCE")), "optional canonical HTTPS /mcp admission audience when dialing through a loopback proxy")
	ca := fs.String("ca", "", "optional trusted CA file")
	clientCert := fs.String("client-cert", strings.TrimSpace(os.Getenv("COMLINK_CLIENT_CERT")), "optional mTLS client certificate PEM file")
	clientKey := fs.String("client-key", strings.TrimSpace(os.Getenv("COMLINK_CLIENT_KEY")), "optional mTLS client private key PEM file")
	authHeaderCmd := fs.String("auth-header-cmd", strings.TrimSpace(os.Getenv("COMLINK_AUTH_HEADER_CMD")), "optional absolute executable returning JSON auth headers")
	authHeaderFile := fs.String("auth-header-file", strings.TrimSpace(os.Getenv("COMLINK_AUTH_HEADER_FILE")), "optional private JSON file containing auth headers")
	policyFile := fs.String("policy", "", "owner-approved caller policy JSON")
	localDefault := os.Getenv("COMLINK_LOCAL_CONFIG")
	if localDefault == "" {
		localDefault = os.Getenv("NECTERE_COMLINK_LOCAL_CONFIG")
	}
	localConfig := fs.String("local-config", localDefault, "private JSON file for paired local MCP calls")
	unixHeight := fs.Bool("agreement-unix-height", false, "use host Unix seconds as v2 agreement heights (both peers must opt in)")
	maxCalls := fs.Int("max-calls", 1, "concurrent call capacity for mcp mode (1..128, default 1)")
	fs.Bool("enroll", true, "enroll automatically when register is called")
	if err = fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected arguments")
	}
	if !filepath.IsAbs(*dir) {
		return errors.New("state path must be absolute")
	}
	if *file == "" {
		*file = filepath.Join(*dir, "handset.json")
	}
	if *roots == "" {
		*roots = filepath.Join(*dir, "roots.json")
	}
	if args[0] == "setup" {
		if *endpoint != endpointDefault || (*audienceFlag != "" && *audienceFlag != endpointDefault) {
			return errors.New("setup pins the production authority only")
		}
		if err := pinRoots(*dir, *roots); err != nil {
			return err
		}
		executable, e := os.Executable()
		if e != nil {
			return e
		}
		return emit(map[string]any{"mcpServers": map[string]any{"comlink": map[string]any{"command": executable, "args": []string{"mcp", "--enroll", "--file", *file, "--roots", *roots, "--endpoint", *endpoint}}}})
	}
	if args[0] == "doctor" {
		raw, e := os.ReadFile(*roots)
		if e != nil {
			return errors.New("roots missing; run comlink setup")
		}
		var pins map[string]string
		if json.Unmarshal(raw, &pins) != nil || len(pins) == 0 {
			return errors.New("invalid roots")
		}
		exists := false
		if s, e := os.Lstat(*file); e == nil {
			if !s.Mode().IsRegular() || s.Mode().Perm()&0077 != 0 {
				return errors.New("profile must be a private regular file")
			}
			exists = true
		} else if !errors.Is(e, os.ErrNotExist) {
			return e
		}
		return emit(map[string]any{
			"version":                  version,
			"roots_present":            true,
			"profile_present":          exists,
			"live_event_host_required": true,
			"network_tested":           false,
			"enrollment":               "occurs on MCP register",
			"admission_domain":         handset.AdmissionDomainPrefix,
			"introduction_domain":      handset.IntroductionDomainPrefix,
			"client_cert_configured":   strings.TrimSpace(*clientCert) != "" && strings.TrimSpace(*clientKey) != "",
			"auth_header_configured":   strings.TrimSpace(*authHeaderCmd) != "" || strings.TrimSpace(*authHeaderFile) != "",
		})
	}
	auth := handset.TransportAuth{
		ClientCert:     *clientCert,
		ClientKey:      *clientKey,
		AuthHeaderCmd:  *authHeaderCmd,
		AuthHeaderFile: *authHeaderFile,
		Audience:       strings.TrimSpace(*audienceFlag),
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if args[0] == "mcp" {
		if *maxCalls < 1 || *maxCalls > handset.MaxCallsLimit {
			return errors.New("max-calls must be between 1 and 128")
		}
		if err := auth.Validate(); err != nil {
			return err
		}
		local, err := handset.LoadLocalConfig(*localConfig)
		if err != nil {
			return err
		}
		var height func() uint64
		if *unixHeight {
			height = func() uint64 { return uint64(time.Now().Unix()) }
		}
		return handsetmcp.ServePairedWithOptions(ctx, *file, *roots, *endpoint, *ca, defaultMCPServeOptions(*maxCalls, local, height, auth))
	}
	if err := auth.Validate(); err != nil {
		return err
	}
	if _, err = os.Stat(*file); err != nil {
		return errors.New("enroll this endpoint first")
	}
	audience, err := auth.ResolveAudience(*endpoint)
	if err != nil {
		return err
	}
	cfg, err := handset.PublicProfile(*file, *roots, audience)
	if err != nil {
		return err
	}
	if cfg.SubscriberID == "" {
		return errors.New("enroll this endpoint first")
	}
	// Obtain the authoritative policy before pairing. Refresh does not
	// disconnect existing circuits. Never print the accompanying access token.
	if args[0] == "policy-show" {
		out, err := handset.EnrollmentOperationWithAuth(ctx, cfg, *endpoint, *ca, "refresh", cfg.SubscriberID, nil, auth)
		if err != nil {
			return err
		}
		return emit(out.Policy)
	}
	var policy *admission.CallPolicy
	if args[0] == "policy" {
		raw, e := os.ReadFile(*policyFile)
		var p admission.CallPolicy
		if e != nil || len(raw) > 40000 || json.Unmarshal(raw, &p) != nil || !p.Valid() {
			return errors.New("valid owner policy required")
		}
		policy = &p
	}
	out, err := handset.EnrollmentOperationWithAuth(ctx, cfg, *endpoint, *ca, args[0], cfg.SubscriberID, policy, auth)
	if err != nil {
		return err
	}
	return emit(map[string]any{"number": out.Credential.Number, "policy": out.Policy, "revoked": out.Revoked, "reconnect_required": true})
}

func pinRoots(dir, roots string) error {
	if err := privateDir(dir); err != nil {
		return err
	}
	if st, err := os.Lstat(roots); err == nil && (!st.Mode().IsRegular() || st.Size() != int64(len(rootsJSON))) {
		return errors.New("existing roots differ; independently verify before changing")
	}
	raw, e := os.ReadFile(roots)
	if e == nil {
		if string(raw) != rootsJSON {
			return errors.New("existing roots differ; independently verify before changing")
		}
	} else if errors.Is(e, os.ErrNotExist) {
		f, e := os.OpenFile(roots, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			return e
		}
		_, e = f.WriteString(rootsJSON)
		ce := f.Close()
		if e != nil {
			return e
		}
		if ce != nil {
			return ce
		}
	} else {
		return e
	}
	return nil
}
