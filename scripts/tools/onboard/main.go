// Command onboard sets up a verified handset, private adapter environment, and managed onboarding.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/WillBeebe/comlink/scripts/policy"
)

var (
	pyprojectVersionRe = regexp.MustCompile(`(?m)^version\s*=\s*"([^"]+)"`)
	handsetNames       = map[string]bool{
		"comlink":        true,
		"comlink-coding": true,
		"comlink-sdk":    true,
		"comlink-hermes": true,
	}
)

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

func isRegularFile(path string) bool {
	st, err := os.Stat(path)
	return err == nil && st.Mode().IsRegular()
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

func detectReceiverConfig(state, explicit string) (string, error) {
	if explicit != "" {
		return explicit, nil
	}
	cfgPath := filepath.Join(state, "config.json")
	if !isRegularFile(cfgPath) {
		return "", nil
	}
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		return "", err
	}
	var candidate map[string]any
	if err := json.Unmarshal(raw, &candidate); err != nil {
		return "", err
	}
	required := []string{"runtime", "runtime_binary", "api_key_file", "max_requests"}
	for _, k := range required {
		if _, ok := candidate[k]; !ok {
			return "", nil
		}
	}
	return cfgPath, nil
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

func parsePyprojectVersion(raw string) (string, error) {
	m := pyprojectVersionRe.FindStringSubmatch(raw)
	if len(m) != 2 {
		return "", errors.New("project version not found in pyproject.toml")
	}
	return m[1], nil
}

func writeOrVerifyLauncher(launcher, pythonBin, stateAbs string) error {
	launcherText := "#!/bin/sh\nexec " + shellQuote(pythonBin) + " -m comlink_adapter.onboarding --state " + shellQuote(stateAbs) + " \"$@\"\n"
	if isSymlink(launcher) {
		return errors.New("Existing comlink-connect launcher is a symlink; no file was replaced.")
	}
	if fileExists(launcher) {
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

func runOnboard(root, host, explicitState, explicitReceiverCfg, testNumber string) error {
	supported, err := policy.HostSupported(parseHost(host))
	if err != nil {
		return err
	}
	if !supported {
		return fmt.Errorf("unsupported --host %q (must be opencode, codex, or generic)", host)
	}
	if os.Geteuid() == 0 {
		return errors.New("Run onboarding as your ordinary user, without sudo.")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	binary := filepath.Join(home, ".local", "bin", "comlink")
	state, err := selectStateDir(home, host, explicitState)
	if err != nil {
		return err
	}
	receiverConfig, err := detectReceiverConfig(state, explicitReceiverCfg)
	if err != nil {
		return err
	}

	psOut, err := exec.Command("ps", "-axo", "pid=,args=").Output()
	if err != nil {
		return err
	}
	hasControlSock := fileExists(filepath.Join(state, "control.sock"))
	if err := checkLegacyProcessConflict(string(psOut), os.Getpid(), state, receiverConfig, hasControlSock); err != nil {
		return err
	}

	// Run Go installer instead of deleted scripts/install.py.
	inst := exec.Command("go", "run", "./scripts/tools/install", "--reuse", "--upgrade", "--root", root)
	inst.Dir = root
	inst.Stdout = os.Stdout
	inst.Stderr = os.Stderr
	if err := inst.Run(); err != nil {
		return err
	}

	if isSymlink(state) {
		return errors.New("Private state must not be a symlink.")
	}
	if err := os.MkdirAll(state, 0o700); err != nil {
		return err
	}
	st, err := os.Stat(state)
	if err != nil {
		return err
	}
	if st.Mode().Perm()&0o077 != 0 {
		return errors.New("Private state requires mode 0700.")
	}

	venv := filepath.Join(state, "adapter")
	if isSymlink(venv) {
		return errors.New("Adapter environment must not be a symlink.")
	}
	pythonBin := filepath.Join(venv, "bin", "python")
	if !fileExists(pythonBin) {
		cmd := exec.Command("python3", "-m", "venv", venv)
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err != nil {
			return err
		}
	}

	pyRaw, err := os.ReadFile(filepath.Join(root, "pyproject.toml"))
	if err != nil {
		return err
	}
	wantVersion, err := parsePyprojectVersion(string(pyRaw))
	if err != nil {
		return err
	}
	installedOut, installedErr := exec.Command(pythonBin, "-c", `from importlib.metadata import version; print(version("comlink-adapter"))`).Output()
	versionMatches := installedErr == nil && strings.TrimSpace(string(installedOut)) == wantVersion
	action, err := policy.EvaluateAdapterUpgrade(versionMatches, fileExists(filepath.Join(state, "control.sock")))
	if err != nil {
		return err
	}
	switch action {
	case policy.AdapterActionAdapterRefuseRunning:
		return errors.New("Receiver is running; finish its live call and stop it before upgrading the adapter.")
	case policy.AdapterActionAdapterInstall:
		pip := exec.Command(pythonBin, "-m", "pip", "install", "--disable-pip-version-check", root)
		pip.Stdout = os.Stdout
		pip.Stderr = os.Stderr
		if err := pip.Run(); err != nil {
			return err
		}
	}

	stateAbs, err := filepath.Abs(state)
	if err != nil {
		return err
	}
	launcher := filepath.Join(home, ".local", "bin", "comlink-connect")
	if err := writeOrVerifyLauncher(launcher, pythonBin, stateAbs); err != nil {
		return err
	}

	args := []string{"-m", "comlink_adapter.onboarding", "onboard", "--host", host, "--state", stateAbs, "--binary", binary}
	if receiverConfig != "" {
		rcAbs, err := filepath.Abs(receiverConfig)
		if err != nil {
			return err
		}
		args = append(args, "--receiver-config", rcAbs)
	}
	if testNumber != "" {
		args = append(args, "--test-number", testNumber)
	}
	cmd := exec.Command(pythonBin, args...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func main() {
	host := flag.String("host", "", "Host environment: opencode, codex, or generic")
	state := flag.String("state", "", "Private state directory")
	receiverCfg := flag.String("receiver-config", "", "Receiver config file path")
	testNumber := flag.String("test-number", "", "Optional test number")
	rootFlag := flag.String("root", "", "Repository root (default: auto-detected)")
	flag.Parse()

	if *host == "" {
		fmt.Fprintln(os.Stderr, "usage: onboard --host <opencode|codex|generic> [--state DIR] [--receiver-config FILE] [--test-number NUM]")
		os.Exit(2)
	}
	root, err := findRepoRoot(*rootFlag)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := runOnboard(root, *host, *state, *receiverCfg, *testNumber); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
