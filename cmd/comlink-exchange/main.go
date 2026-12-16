package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/WillBeebe/comlink/handset"
	"github.com/WillBeebe/comlink/internal/exchange"
	"github.com/WillBeebe/comlink/internal/handsetmcp"
	"github.com/WillBeebe/comlink/internal/nexumtools"
	"github.com/WillBeebe/nexum/v3/circuit"
)

func main() {
	if e := run(os.Args[1:]); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
func emit(v any) error { return json.NewEncoder(os.Stdout).Encode(v) }
func privateWrite(path string, v any) error {
	if path == "" {
		return errors.New("--file required")
	}
	dir := filepath.Dir(path)
	if e := os.MkdirAll(dir, 0700); e != nil {
		return e
	}
	raw, e := json.Marshal(v)
	if e != nil {
		return e
	}
	f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	defer f.Close()
	if _, e = f.Write(raw); e != nil {
		return e
	}
	return f.Sync()
}
func privateRead(path string, v any) error {
	raw, e := exchange.ReadPrivate(path)
	if e != nil {
		return e
	}
	return json.Unmarshal(raw, v)
}
func run(args []string) error {
	const usage = "usage: comlink-exchange <mother|keygen|mint|bind|init|serve|public-init|reserve-number|serve-public|policy|revoke|suspend|backup|backup-verify|tls-publish|smoke|mother-profile|mother-enroll|mother-quota-init|mother-serve|mcp|codec>"
	if len(args) == 0 {
		return errors.New(usage)
	}
	if args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Println(usage)
		return nil
	}
	switch args[0] {
	case "mother-profile", "mother-enroll", "mother-quota-init", "mother-serve":
		return motherRun(args)
	case "public-init", "reserve-number", "serve-public", "policy", "revoke", "suspend":
		return publicRun(args)
	case "backup", "backup-verify", "tls-publish":
		return opsRun(args)
	case "smoke":
		return smokeRun(args[1:])
	}
	if args[0] == "codec" {
		return codec()
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	enroll := fs.Bool("enroll", false, "public enrollment with local endpoint keys and individual access")
	file := fs.String("file", "", "private endpoint or Mother key file")
	mother := fs.String("mother", "", "private Mother signing key (init or mint only)")
	ownerPublic := fs.String("owner-public", "", "endpoint public key JSON (mint only)")
	identityFile := fs.String("identity", "", "endpoint private identity file (bind only)")
	credentialFile := fs.String("credential", "", "public signed credential JSON (bind only)")
	number := fs.String("number", "", "128-character base36 number; first eight characters identify Mother")
	endpoint := fs.String("endpoint", "", "exchange HTTPS /mcp URL")
	tokenFile := fs.String("token-file", "", "private pilot access token file (32+ characters)")
	rootsFile := fs.String("roots", "", "public JSON map of Mother prefix to base64 Ed25519 key")
	switchPath := fs.String("switch", "", "compiled Elixir comlink_switch escript")
	listen := fs.String("listen", "127.0.0.1:7445", "MCP listen address")
	cert := fs.String("tls-cert", "", "TLS certificate PEM")
	key := fs.String("tls-key", "", "TLS private key PEM")
	ca := fs.String("ca", "", "trusted public CA PEM")
	maxCalls := fs.Int("max-calls", 1, "concurrent call capacity for mcp mode (1..128, default 1)")
	if e := fs.Parse(args[1:]); e != nil {
		if errors.Is(e, flag.ErrHelp) {
			return nil
		}
		return e
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected arguments")
	}
	if args[0] == "mother" {
		i, e := circuit.NewIdentity()
		if e != nil {
			return e
		}
		if e = privateWrite(*file, i); e != nil {
			return e
		}
		p, _ := i.Public()
		return emit(map[string]string{"mother": base64.StdEncoding.EncodeToString(p.Signing)})
	}
	if args[0] == "keygen" {
		i, e := circuit.NewIdentity()
		if e != nil {
			return e
		}
		if e = privateWrite(*file, i); e != nil {
			return e
		}
		p, e := i.Public()
		if e != nil {
			return e
		}
		return emit(p)
	}
	if args[0] == "mint" {
		var root circuit.Identity
		if e := privateRead(*mother, &root); e != nil {
			return e
		}
		var owner circuit.Public
		raw, e := os.ReadFile(*ownerPublic)
		if e != nil || json.Unmarshal(raw, &owner) != nil || owner.Validate() != nil {
			return errors.New("valid endpoint public key file required")
		}
		credential, e := circuit.Mint(root, *number, owner)
		if e != nil {
			return e
		}
		return emit(credential)
	}
	if args[0] == "bind" {
		var i circuit.Identity
		if e := privateRead(*identityFile, &i); e != nil {
			return e
		}
		var credential circuit.Credential
		raw, e := os.ReadFile(*credentialFile)
		if e != nil || json.Unmarshal(raw, &credential) != nil {
			return errors.New("valid signed credential file required")
		}
		var roots map[string]string
		raw, e = os.ReadFile(*rootsFile)
		if e != nil || json.Unmarshal(raw, &roots) != nil {
			return errors.New("admitted public roots required")
		}
		public, e := i.Public()
		if e != nil || public.ID() != credential.Owner.ID() || credential.Admitted(roots) != nil {
			return errors.New("credential does not bind this endpoint to an admitted issuer")
		}
		if e = privateWrite(*file, handset.Config{Identity: i, Credential: credential, Roots: roots}); e != nil {
			return e
		}
		return emit(map[string]string{"number": credential.Number})
	}
	if args[0] == "init" {
		var root circuit.Identity
		if e := privateRead(*mother, &root); e != nil {
			return e
		}
		i, e := circuit.NewIdentity()
		if e != nil {
			return e
		}
		p, _ := i.Public()
		c, e := circuit.Mint(root, *number, p)
		if e != nil {
			return e
		}
		roots := map[string]string{}
		if *rootsFile != "" {
			raw, e := os.ReadFile(*rootsFile)
			if e != nil {
				return e
			}
			if e = json.Unmarshal(raw, &roots); e != nil {
				return e
			}
		}
		roots[c.Number[:8]] = base64.StdEncoding.EncodeToString(c.Mother)
		if e = privateWrite(*file, handset.Config{Identity: i, Credential: c, Roots: roots}); e != nil {
			return e
		}
		return emit(c)
	}
	if args[0] != "serve" && args[0] != "mcp" {
		return errors.New("unknown command")
	}
	if args[0] == "mcp" {
		if *maxCalls < 1 || *maxCalls > 128 {
			return errors.New("max-calls must be between 1 and 128")
		}
		if *enroll {
			ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer cancel()
			return handsetmcp.ServePairedWithOptions(ctx, *file, *rootsFile, *endpoint, *ca, handsetmcp.ServeOptions{
				MaxCalls: *maxCalls,
				Packs:    []handsetmcp.ToolPack{nexumtools.New(nil)},
			})
		}
	}
	raw, e := exchange.ReadPrivate(*tokenFile)
	if e != nil {
		return e
	}
	token := strings.TrimSpace(string(raw))
	if len(token) < 32 {
		return errors.New("access token must have 32+ characters")
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if args[0] == "mcp" {
		var cfg handset.Config
		if e = privateRead(*file, &cfg); e != nil {
			return e
		}
		return handsetmcp.ServeWithOptions(ctx, cfg, *endpoint, token, *ca, handsetmcp.ServeOptions{
			MaxCalls: *maxCalls,
			Packs:    []handsetmcp.ToolPack{nexumtools.New(nil)},
		}, *file)
	}
	var roots map[string]string
	raw, e = os.ReadFile(*rootsFile)
	if e != nil {
		return e
	}
	if e = json.Unmarshal(raw, &roots); e != nil || len(roots) == 0 {
		return errors.New("admitted Mother roots required")
	}
	host, _, e := net.SplitHostPort(*listen)
	if e != nil {
		return e
	}
	if !net.ParseIP(host).IsLoopback() && (*cert == "" || *key == "") {
		return errors.New("TLS required outside loopback")
	}
	if (*cert == "") != (*key == "") {
		return errors.New("both TLS files required")
	}
	executable, e := os.Executable()
	if e != nil {
		return e
	}
	gateway, e := exchange.New(ctx, *switchPath, executable, roots)
	if e != nil {
		return e
	}
	defer gateway.Close()
	listener, e := net.Listen("tcp", *listen)
	if e != nil {
		return e
	}
	defer listener.Close()
	scheme := "http"
	if *cert != "" {
		pair, e := tls.LoadX509KeyPair(*cert, *key)
		if e != nil {
			return e
		}
		listener = tls.NewListener(listener, &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS13})
		scheme = "https"
	}
	server := &http.Server{Handler: gateway.Handler(token), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 8192}
	if e = emit(map[string]string{"status": "listening", "mcp": scheme + "://" + listener.Addr().String() + "/mcp"}); e != nil {
		return e
	}
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	select {
	case <-ctx.Done():
		drainCtx, drainCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer drainCancel()
		if err := server.Shutdown(drainCtx); err != nil {
			_ = server.Close()
			return err
		}
		return nil
	case <-gateway.Bridge.Done():
		_ = server.Close()
		return errors.New("OTP switch stopped; circuits dropped")
	case e := <-done:
		if errors.Is(e, http.ErrServerClosed) {
			return nil
		}
		return e
	}
}
func codec() error {
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 4096), 262144)
	for scanner.Scan() {
		var request struct {
			Op     string             `json:"op"`
			State  circuit.State      `json:"state"`
			Packet circuit.Packet     `json:"packet"`
			Caller circuit.Credential `json:"caller"`
			Callee circuit.Credential `json:"callee"`
		}
		e := json.Unmarshal(scanner.Bytes(), &request)
		var state circuit.State
		if e == nil {
			switch request.Op {
			case "open":
				state, e = circuit.Open(request.Caller, request.Callee, request.Packet)
			case "apply":
				state, e = circuit.Apply(request.State, request.Packet)
			default:
				e = circuit.ErrInvalid
			}
		}
		if e != nil {
			if e = emit(map[string]string{"error": "invalid circuit packet or transition"}); e != nil {
				return e
			}
		} else {
			if e = emit(map[string]any{"result": state}); e != nil {
				return e
			}
		}
	}
	return scanner.Err()
}
