// Command onboard installs a verified native handset and configures its managed receiver.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/WillBeebe/comlink/adapter"
	"github.com/WillBeebe/comlink/handset"
	"github.com/WillBeebe/comlink/internal/clientversion"
	"github.com/WillBeebe/comlink/scripts/internal/clientrelease"
	"github.com/WillBeebe/comlink/scripts/policy"
)

var handsetNames = map[string]bool{
	"comlink":        true,
	"comlink-coding": true,
	"comlink-sdk":    true,
	"comlink-hermes": true,
}

func parseHost(raw string) policy.OnboardHost {
	switch raw {
	case "opencode":
		return policy.OnboardHostHostOpenCode
	case "codex":
		return policy.OnboardHostHostCodex
	case "generic":
		return policy.OnboardHostHostGeneric
	default:
		return policy.OnboardHostHostUnknown
	}
}

func findRepoRoot(explicit string) (string, error) {
	if explicit != "" {
		return filepath.Abs(explicit)
	}
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			if st, err := os.Stat(filepath.Join(dir, "scripts", "tools", "install")); err == nil && st.IsDir() {
				return dir, nil
			}
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", errors.New("could not locate Comlink repository root")
		}
		dir = parent
	}
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func isSymlink(path string) bool {
	lst, err := os.Lstat(path)
	return err == nil && lst.Mode()&os.ModeSymlink != 0
}

func selectStateDir(home, host, explicitState string) (string, error) {
	defaultState := filepath.Join(home, ".local", "share", "comlink")
	legacyState := filepath.Join(home, ".local", "share", "comlink-"+host)
	choice, err := policy.EvaluateIdentitySelection(
		explicitState != "",
		fileExists(filepath.Join(defaultState, "handset.json")),
		fileExists(filepath.Join(legacyState, "handset.json")),
	)
	if err != nil {
		return "", err
	}
	switch choice {
	case policy.IdentityChoiceUseExplicitState:
		return explicitState, nil
	case policy.IdentityChoiceUseDefaultState:
		return defaultState, nil
	case policy.IdentityChoiceUseLegacyState:
		return legacyState, nil
	default:
		return "", errors.New("Two existing identities found; select --state explicitly. No new number was created.")
	}
}

func checkLegacyProcessConflict(psOutput string, selfPID int, state, receiverConfig string, hasControlSock bool) error {
	handsetPath := filepath.Join(state, "handset.json")
	selfStr := strconv.Itoa(selfPID)
	for _, line := range strings.Split(psOutput, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		idx := strings.IndexAny(trimmed, " \t")
		if idx <= 0 {
			continue
		}
		pid := trimmed[:idx]
		if pid == selfStr {
			continue
		}
		cmdline := strings.TrimSpace(trimmed[idx:])
		words := strings.Fields(cmdline)
		isHandset := false
		limit := len(words)
		if limit > 2 {
			limit = 2
		}
		for _, w := range words[:limit] {
			if handsetNames[filepath.Base(w)] {
				isHandset = true
				break
			}
		}
		isBridge := strings.Contains(cmdline, "-m comlink_adapter.coding") || strings.Contains(cmdline, "-m comlink_adapter.hermes")
		matchesState := strings.Contains(cmdline, handsetPath) || (receiverConfig != "" && strings.Contains(cmdline, receiverConfig))
		verdict, err := policy.EvaluateProcessConflict(isHandset || isBridge, matchesState, hasControlSock)
		if err != nil {
			return err
		}
		if verdict == policy.ProcessVerdictProcessLegacyActive {
			return errors.New("An existing handset is using this identity. Finish its live call and stop that legacy receiver before migration; no call was interrupted.")
		}
	}
	return nil
}

func writeOrVerifyLauncher(launcher, binary, stateAbs string) error {
	launcherText := "#!/bin/sh\nset -eu\naction=${1:-status}\nif [ \"$#\" -gt 0 ]; then shift; fi\nexec " + shellQuote(binary) + " connect \"$action\" --state " + shellQuote(stateAbs) + " \"$@\"\n"
	if isSymlink(launcher) {
		return errors.New("Existing comlink-connect launcher is a symlink; no file was replaced.")
	}
	if info, err := os.Lstat(launcher); err == nil {
		if !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 || info.Mode().Perm()&0100 == 0 {
			return errors.New("unsafe existing launcher")
		}
		existing, err := os.ReadFile(launcher)
		if err != nil {
			return err
		}
		if string(existing) != launcherText {
			return errors.New("Existing comlink-connect belongs to another setup; select its state explicitly.")
		}
		return nil
	}
	f, err := os.OpenFile(launcher, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o700)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.WriteString(launcherText)
	return err
}

type options struct {
	root, host, state, config, testNumber, candidate, pin string
	fromSource, upgrade, approveTest, service             bool
}

func stageClient(ctx context.Context, o options, stage string) error {
	args := []string{"run", "-mod=readonly", "./scripts/tools/install", "--root", o.root, "--install-home", stage}
	if o.fromSource {
		args = append(args, "--from-source")
	}
	if o.candidate != "" || o.pin != "" {
		if o.candidate == "" {
			return errors.New("--manifest-sha256 requires --candidate")
		}
		path, err := filepath.Abs(o.candidate)
		if err != nil {
			return err
		}
		args = append(args, "--candidate", path, "--manifest-sha256", o.pin)
	}
	cmd := exec.CommandContext(ctx, "go", args...)
	cmd.Dir = o.root
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func verifyReceiver(ctx context.Context, binary string) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	raw, err := exec.CommandContext(ctx, binary, "version").Output()
	var info clientversion.Info
	if err != nil || json.Unmarshal(raw, &info) != nil || info.Version == "" || info != clientversion.Current(info.Version) || info.ManagedReceiver != 1 {
		return errors.New("staged client lacks a compatible managed receiver")
	}
	if err := exec.CommandContext(ctx, binary, "connect", "receiver", "--help").Run(); err != nil {
		return errors.New("staged receiver command is unavailable")
	}
	return nil
}

func runOnboard(ctx context.Context, o options, install func(context.Context, options, string) error) error {
	supported, err := policy.HostSupported(parseHost(o.host))
	if err != nil || !supported {
		return errors.New("--host must be opencode, codex or generic")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	binDir := filepath.Join(home, ".local", "bin")
	binary := filepath.Join(binDir, "comlink")
	launcher := filepath.Join(binDir, "comlink-connect")
	for _, dir := range []string{home, filepath.Join(home, ".local"), binDir} {
		if !clientrelease.IsSafeParentDir(dir) {
			return errors.New("unsafe installation directory")
		}
	}
	if err := clientrelease.CheckTarget(binary, true, o.upgrade); err != nil {
		return err
	}
	state, err := selectStateDir(home, o.host, o.state)
	if err != nil {
		return err
	}
	if !filepath.IsAbs(state) || strings.ContainsAny(state+binary, "\r\n") {
		return errors.New("absolute state path without line breaks required")
	}
	if o.config == "" {
		if _, err := adapter.ManagedConfig(state); err != nil {
			return errors.New("first setup requires --receiver-config with an approved private file")
		}
	} else if !filepath.IsAbs(o.config) {
		return errors.New("absolute --receiver-config path required")
	} else if _, err := adapter.ReadPrivate(o.config); err != nil {
		return errors.New("invalid private receiver config")
	}
	number, err := adapter.ApprovedTestNumber(o.approveTest, o.testNumber)
	if err != nil {
		return err
	}
	psOut, err := exec.CommandContext(ctx, "ps", "-axo", "pid=,args=").Output()
	if err != nil {
		return err
	}
	if err := checkLegacyProcessConflict(string(psOut), os.Getpid(), state, o.config, false); err != nil {
		return err
	}
	if err := os.MkdirAll(binDir, 0700); err != nil {
		return err
	}
	stage, err := os.MkdirTemp(binDir, ".comlink-onboard-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	if err := install(ctx, o, stage); err != nil {
		return err
	}
	staged := filepath.Join(stage, ".local", "bin", "comlink")
	if err := verifyReceiver(ctx, staged); err != nil {
		return err
	}
	state, err = adapter.PrivateDir(state)
	if err != nil {
		return err
	}
	if _, err := os.Lstat(filepath.Join(state, "control.sock")); !errors.Is(err, os.ErrNotExist) {
		return errors.New("receiver socket exists; stop the previous receiver before onboarding")
	}
	result, err := configure(ctx, o, state, number, staged, binary, launcher)
	if err != nil {
		return err
	}
	result["state"] = state
	result["ready"] = false
	result["network_tested"] = false
	result["receiver_started"] = false
	result["foreground_command"] = adapter.OnboardingCommand(launcher, state, "receiver")
	if o.service {
		result["service_name"] = adapter.ServiceName(state)
		if err := startService(ctx, state, runServiceCommand); err != nil {
			return fmt.Errorf("client configured, service start incomplete: %w", err)
		}
		result["receiver_started"] = true
	}
	return json.NewEncoder(os.Stdout).Encode(result)
}

// configure commits host configuration last. Rollback only covers local files
// written by setup, before an opted-in service may enroll or spend a request.
func configure(ctx context.Context, o options, state, number, staged, binary, launcher string) (result map[string]any, err error) {
	lock, err := adapter.LockReceiver(state)
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	release, err := handset.LeaseProfile(filepath.Join(state, "handset.json"))
	if err != nil {
		return nil, err
	}
	defer release()
	var changes fileChanges
	defer func() { err = errors.Join(err, changes.finish(err == nil)) }()
	if err = changes.apply(func() error { return writeOrVerifyLauncher(launcher, binary, state) }, launcher); err != nil {
		return nil, err
	}
	if o.service {
		servicePath, serviceText, err := serviceConfig(state, launcher)
		if err != nil {
			return nil, err
		}
		dir := filepath.Dir(servicePath)
		if !clientrelease.IsSafeParentDir(dir) {
			return nil, errors.New("unsafe service directory")
		}
		if err = os.MkdirAll(dir, 0700); err != nil {
			return nil, err
		}
		if err = changes.apply(func() error { return writeUnit(servicePath, serviceText) }, servicePath); err != nil {
			return nil, err
		}
	}
	err = changes.apply(func() error {
		for _, action := range []string{"setup", "doctor"} {
			if err := exec.CommandContext(ctx, staged, action, "--state", state).Run(); err != nil {
				return fmt.Errorf("staged handset %s failed, check private state and root pins", action)
			}
		}
		return nil
	}, filepath.Join(state, "roots.json"))
	if err != nil {
		return nil, err
	}
	err = changes.apply(func() error { return adapter.PrepareReceiver(state, o.config, number) },
		filepath.Join(state, "receiver-budget.json"), filepath.Join(state, "managed-receiver.json"), filepath.Join(state, "handset.json.contacts.json"))
	if err != nil {
		return nil, err
	}
	var outcome string
	err = changes.apply(func() error {
		var activateErr error
		outcome, activateErr = clientrelease.Activate(binary, staged, true, o.upgrade)
		return activateErr
	}, binary, filepath.Join(filepath.Dir(binary), clientrelease.NoticesName))
	if err != nil {
		return nil, err
	}
	if err = verifyReceiver(ctx, binary); err != nil {
		return nil, err
	}
	result, err = adapter.ConfigureHost(o.host, launcher, state, "")
	if err != nil {
		return nil, err
	}
	result["installation"] = outcome
	return result, nil
}

func main() {
	var o options
	flag.StringVar(&o.host, "host", "", "opencode, codex or generic")
	flag.StringVar(&o.state, "state", "", "absolute private state directory")
	flag.StringVar(&o.config, "receiver-config", "", "absolute path to an approved private receiver configuration")
	flag.BoolVar(&o.approveTest, "approve-test", false, "allow the packaged test contact for probes only")
	flag.StringVar(&o.testNumber, "test-number", "", "approve a specific probe-only contact")
	flag.StringVar(&o.root, "root", "", "repository checkout")
	flag.BoolVar(&o.upgrade, "upgrade", false, "replace an existing handset with a rollback copy")
	flag.BoolVar(&o.fromSource, "from-source", false, "install from this reviewed checkout")
	flag.StringVar(&o.candidate, "candidate", "", "built client release directory")
	flag.StringVar(&o.pin, "manifest-sha256", "", "trusted candidate SHA256SUMS digest")
	flag.BoolVar(&o.service, "service", false, "install and start the per-user receiver, allowing registration and bounded receiving")
	flag.Parse()
	if flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	root, err := findRepoRoot(o.root)
	if err == nil {
		o.root = root
		err = runOnboard(context.Background(), o, stageClient)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "Comlink setup incomplete:", err)
		os.Exit(1)
	}
}
