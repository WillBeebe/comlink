package main

import (
	"context"
	"encoding/xml"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/WillBeebe/comlink/adapter"
)

func serviceConfig(state, launcher string) (string, string, error) {
	manager, err := adapter.SupportedServiceManager()
	if err != nil {
		return "", "", err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", "", err
	}
	name := adapter.ServiceName(state)
	cmd := adapter.OnboardingCommand(launcher, state, "receiver")
	if manager == "systemd-user" {
		dir := os.Getenv("XDG_CONFIG_HOME")
		if dir == "" {
			dir = filepath.Join(home, ".config")
		}
		if !filepath.IsAbs(dir) {
			return "", "", errors.New("XDG_CONFIG_HOME must be absolute")
		}
		return filepath.Join(dir, "systemd", "user", name+".service"), adapter.RenderSystemdUnit(cmd), nil
	}
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>Label</key><string>` + name + `</string><key>ProgramArguments</key><array>`)
	for _, arg := range cmd {
		b.WriteString("<string>")
		if err := xml.EscapeText(&b, []byte(arg)); err != nil {
			return "", "", err
		}
		b.WriteString("</string>")
	}
	b.WriteString(`</array><key>RunAtLoad</key><true/><key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict><key>ThrottleInterval</key><integer>30</integer></dict></plist>`)
	return filepath.Join(home, "Library", "LaunchAgents", name+".plist"), b.String(), nil
}

func writeUnit(path, unit string) error {
	if raw, err := os.ReadFile(path); err == nil {
		if string(raw) != unit {
			return errors.New("conflicting receiver service; no unit replaced")
		}
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = f.WriteString(unit)
	return errors.Join(err, f.Close())
}

func runServiceCommand(ctx context.Context, program string, args ...string) error {
	return exec.CommandContext(ctx, program, args...).Run()
}

func startService(ctx context.Context, state string, run func(context.Context, string, ...string) error) error {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	path, _, err := serviceConfig(state, "")
	if err != nil {
		return err
	}
	if filepath.Ext(path) == ".service" {
		if err := run(ctx, "systemctl", "--user", "daemon-reload"); err != nil {
			return err
		}
		if err := run(ctx, "systemctl", "--user", "enable", "--now", filepath.Base(path)); err != nil {
			return err
		}
	} else if err := run(ctx, "launchctl", "bootstrap", "gui/"+strconv.Itoa(os.Getuid()), path); err != nil {
		return err
	}
	// Local control confirms process startup only. A live, matched return
	// call and available receiving allocation are separately required.
	req := map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": "comlink_status"}}
	for {
		resp, err := adapter.RequestUnixControl(ctx, state, req, time.Second)
		result, _ := resp["result"].(map[string]any)
		if err == nil && result["isError"] == false {
			return nil
		}
		select {
		case <-ctx.Done():
			return errors.New("receiver control socket did not become available")
		case <-time.After(150 * time.Millisecond):
		}
	}
}
