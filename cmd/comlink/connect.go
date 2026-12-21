package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/WillBeebe/comlink/adapter"
	"github.com/WillBeebe/comlink/handset"
)

const connectUsage = "usage: comlink connect <setup|receiver|mcp|status|contacts|invitation|add-contact|send|test|pause> [--state ABSOLUTE_DIRECTORY]"

func runConnect(args []string) error {
	if len(args) == 0 {
		return errors.New(connectUsage)
	}
	if len(args) == 1 && (args[0] == "--help" || args[0] == "-h") {
		fmt.Fprintln(os.Stderr, connectUsage)
		return nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	action := args[0]
	fs := flag.NewFlagSet("comlink connect "+action, flag.ContinueOnError)
	state := fs.String("state", filepath.Join(home, ".local", "share", "comlink"), "private state directory")
	var config, testNumber, name, number, target, query string
	var published, approve, withdraw, stdin bool
	switch action {
	case "setup":
		fs.StringVar(&config, "receiver-config", "", "absolute path to a private approved receiver configuration")
		fs.BoolVar(&published, "approve-test", false, "allow the published connection test contact for probes only")
		fs.StringVar(&testNumber, "test-number", "", "approve this exact probe-only number")
	case "contacts":
		fs.StringVar(&query, "query", "", "filter local contacts")
	case "add-contact":
		fs.StringVar(&name, "name", "", "owner-approved contact name")
		fs.StringVar(&number, "number", "", "exact public number")
		fs.BoolVar(&approve, "approve", false, "allow communication with this number")
		fs.BoolVar(&withdraw, "withdraw", false, "save without communication permission")
	case "test":
		tc, err := adapter.LoadPublishedTestContact()
		if err != nil {
			return err
		}
		fs.StringVar(&name, "contact", tc.Name, "approved connection test contact")
	case "send":
		fs.StringVar(&target, "to", "", "exact approved name or number")
		fs.BoolVar(&stdin, "message-stdin", false, "read a single bounded message from stdin")
	case "receiver", "mcp", "status", "invitation", "pause":
	default:
		return errors.New(connectUsage)
	}
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() != 0 || !filepath.IsAbs(*state) {
		return errors.New(connectUsage)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	payload := map[string]any{}
	switch action {
	case "setup":
		num, err := adapter.ApprovedTestNumber(published, testNumber)
		if err != nil {
			return err
		}
		dir, err := adapter.PrivateDir(*state)
		if err != nil {
			return err
		}
		lock, err := adapter.LockReceiver(dir)
		if err != nil {
			return err
		}
		defer lock.Close()
		unlock, err := handset.LeaseProfile(filepath.Join(dir, "handset.json"))
		if err != nil {
			return err
		}
		defer unlock()
		if err := pinRoots(dir, filepath.Join(dir, "roots.json")); err != nil {
			return err
		}
		if err := adapter.PrepareReceiver(dir, config, num); err != nil {
			return err
		}
		return emit(map[string]any{"configured": true, "network_tested": false, "ready": false})
	case "receiver":
		dir, err := adapter.PrivateDir(*state)
		if err != nil {
			return err
		}
		if err := pinRoots(dir, filepath.Join(dir, "roots.json")); err != nil {
			return err
		}
		cfg, err := adapter.ManagedConfig(dir)
		if err != nil {
			return errors.New("receiver settings missing or invalid; run comlink connect setup")
		}
		cfg.Binary, err = os.Executable()
		if err != nil {
			return err
		}
		r, err := adapter.NewReceiver(cfg, nil, nil, nil)
		if err != nil {
			return errors.New("invalid private receiver configuration or ledger")
		}
		return r.Serve(ctx)
	case "mcp":
		return adapter.RunStdioMCPBridge(ctx, *state, os.Stdin, os.Stdout)
	case "contacts":
		payload["query"] = query
	case "add-contact":
		if approve == withdraw || name == "" || number == "" {
			return errors.New("specify --name, --number and exactly one of --approve or --withdraw")
		}
		payload = map[string]any{"name": name, "number": number, "approved": approve}
	case "test":
		payload["contact"] = name
	case "send":
		if !stdin || target == "" {
			return errors.New("send requires --to and --message-stdin")
		}
		defer context.AfterFunc(ctx, func() { os.Stdin.Close() })()
		msg, err := io.ReadAll(io.LimitReader(os.Stdin, 16385))
		if err != nil || len(msg) == 0 || len(msg) > 16384 || !utf8.Valid(msg) {
			return errors.New("invalid message")
		}
		payload = map[string]any{"to": target, "text": string(msg)}
	}
	req := map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": "comlink_" + strings.ReplaceAll(action, "-", "_"), "arguments": payload}}
	response, err := adapter.RequestUnixControl(ctx, *state, req, 100*time.Second)
	if err != nil {
		return errors.New("managed receiver unavailable or operation cancelled")
	}
	result, _ := response["result"].(map[string]any)
	data, _ := result["structuredContent"].(map[string]any)
	if result["isError"] != false || data == nil {
		return errors.New("managed operation refused; check receiver status and permissions")
	}
	return emit(data)
}
