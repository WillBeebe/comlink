// Command two-agents exercises an existing public exchange with two fresh, local MCP handsets.
//
// Programmed synthetic clients, not a model proof. Creates two subscriber records,
// sets their owner policies, and revokes both on completion. Private profiles and
// speech remain in a temporary private directory/RAM. Incomplete cleanup preserves
// the private profiles for recovery. Evidence contains hashes, counts, pass/fail,
// and any recovery directory path. Does not configure a server or call a provider.
package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	"github.com/WillBeebe/comlink/examples/handset"
	"github.com/WillBeebe/comlink/examples/policy"
)

func validateEndpoint(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	var scheme policy.EndpointScheme
	switch u.Scheme {
	case "https":
		scheme = policy.EndpointSchemeSchemeHTTPS
	case "http":
		scheme = policy.EndpointSchemeSchemeHTTP
	default:
		scheme = policy.EndpointSchemeSchemeOther
	}
	host := u.Hostname()
	isLoopback := host == "127.0.0.1" || host == "::1"
	verdict, err := policy.EvaluateEndpoint(
		scheme,
		isLoopback,
		u.Path == "/mcp",
		u.RawQuery != "" || u.Fragment != "",
		u.User != nil,
		host != "",
	)
	if err != nil {
		return err
	}
	if verdict.Tag() == policy.EndpointVerdictTagEndpointReject {
		reason, _ := verdict.EndpointRejectReason()
		return errors.New(reason.String())
	}
	return nil
}

func sha256File(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func reverseASCII(s string) string {
	b := []byte(s)
	for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
		b[i], b[j] = b[j], b[i]
	}
	return string(b)
}

func randomHex16() (string, error) {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf[:]), nil
}

func expectRefused(fn func() error) error {
	err := fn()
	if errors.Is(err, handset.ErrRefused) {
		return nil
	}
	if err == nil {
		return errors.New("expected refusal missing")
	}
	return fmt.Errorf("expected refusal, got: %w", err)
}

func runAcceptance(binaryPath, rootsPath, endpoint, ca, evidencePath string) error {
	syscall.Umask(0o077)
	if err := validateEndpoint(endpoint); err != nil {
		return err
	}
	binary, err := filepath.Abs(binaryPath)
	if err != nil {
		return err
	}
	roots, err := filepath.Abs(rootsPath)
	if err != nil {
		return err
	}
	binInfo, err := os.Stat(binary)
	if err != nil || !binInfo.Mode().IsRegular() || binInfo.Mode().Perm()&0o111 == 0 {
		return errors.New("public acceptance condition failed: binary not executable")
	}
	rootInfo, err := os.Stat(roots)
	if err != nil || !rootInfo.Mode().IsRegular() {
		return errors.New("public acceptance condition failed: roots file missing")
	}

	binSHA, err := sha256File(binary)
	if err != nil {
		return err
	}
	rootsSHA, err := sha256File(roots)
	if err != nil {
		return err
	}

	// Reserve evidence before enrolling; never overwrite another run's outcome.
	evFile, err := os.OpenFile(evidencePath, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}

	evidence := map[string]any{
		"passed":              false,
		"model_backed":        false,
		"provider_requests":   0,
		"started_at":          time.Now().UTC().Format(time.RFC3339Nano),
		"endpoint":            endpoint,
		"binary_sha256":       binSHA,
		"roots_sha256":        rootsSHA,
		"steps":               []string{},
		"subscribers_created": 0,
		"subscribers_revoked": 0,
	}

	persist := func() {
		raw, err := json.MarshalIndent(evidence, "", "  ")
		if err != nil {
			return
		}
		raw = append(raw, '\n')
		_, _ = evFile.Seek(0, io.SeekStart)
		_, _ = evFile.Write(raw)
		_ = evFile.Truncate(int64(len(raw)))
		_ = evFile.Sync()
	}

	step := func(name string) {
		steps := evidence["steps"].([]string)
		evidence["steps"] = append(steps, name)
		persist()
		fmt.Println(name)
	}

	var nextEnrollment time.Time
	paceEnrollment := func() {
		if d := time.Until(nextEnrollment); d > 0 {
			time.Sleep(d)
		}
		nextEnrollment = time.Now().Add(1100 * time.Millisecond)
	}

	owner := func(command, profile string, extra ...string) error {
		paceEnrollment()
		argv := []string{command, "--file", profile, "--roots", roots, "--endpoint", endpoint}
		argv = append(argv, extra...)
		if ca != "" {
			argv = append(argv, "--ca", ca)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, binary, argv...)
		cmd.Stdout = io.Discard
		cmd.Stderr = io.Discard
		return cmd.Run()
	}

	var agents []*handset.Handset
	var profiles []string
	revoked := map[string]bool{}
	var privateDir string

	closeAgents := func() {
		for i := len(agents) - 1; i >= 0; i-- {
			if err := agents[i].Close(); err != nil {
				evidence["handset_cleanup_failed"] = true
			}
		}
		agents = nil
	}

	defer func() {
		closeAgents()
		if privateDir != "" {
			allRetired := true
			for _, p := range profiles {
				if _, err := os.Stat(p); err == nil && !revoked[p] {
					allRetired = false
					break
				}
			}
			handsetFailed, _ := evidence["handset_cleanup_failed"].(bool)
			verdict, _ := policy.EvaluateCleanup(allRetired, handsetFailed)
			if verdict == policy.CleanupVerdictCleanupRemoveTemp {
				_ = os.RemoveAll(privateDir)
				delete(evidence, "recovery_directory")
			} else {
				evidence["recovery_directory"] = privateDir
				if !allRetired {
					evidence["cleanup_requires_review"] = true
				}
				evidence["passed"] = false
			}
		}
		evidence["finished_at"] = time.Now().UTC().Format(time.RFC3339Nano)
		if handsetFailed, _ := evidence["handset_cleanup_failed"].(bool); handsetFailed {
			evidence["passed"] = false
		}
		persist()
		_ = evFile.Close()
	}()

	runErr := func() error {
		defer func() {
			closeAgents()
			created := evidence["subscribers_created"].(int)
			revokedCount := evidence["subscribers_revoked"].(int)
			passed, _ := evidence["passed"].(bool)
			if revokedCount != created || !passed {
				evidence["cleanup_attempted"] = true
				for _, p := range profiles {
					st, err := os.Stat(p)
					if err != nil || !st.Mode().IsRegular() || revoked[p] {
						continue
					}
					if err := owner("revoke", p); err != nil {
						evidence["cleanup_requires_review"] = true
					} else {
						revoked[p] = true
					}
				}
			}
		}()

		var err error
		privateDir, err = os.MkdirTemp("", "comlink-public-smoke-")
		if err != nil {
			return err
		}
		evidence["recovery_directory"] = privateDir
		persist()

		profiles = []string{
			filepath.Join(privateDir, "a.json"),
			filepath.Join(privateDir, "b.json"),
		}

		connect := func(profile string) (*handset.Handset, string, error) {
			paceEnrollment()
			h, err := handset.Open(binary, profile, roots, endpoint, ca)
			if err != nil {
				return nil, "", err
			}
			agents = append(agents, h)
			num, err := h.RegisterStrict()
			if err != nil {
				return nil, "", err
			}
			return h, num, nil
		}

		a, numberA, err := connect(profiles[0])
		if err != nil {
			return err
		}
		evidence["subscribers_created"] = evidence["subscribers_created"].(int) + 1
		b, numberB, err := connect(profiles[1])
		if err != nil {
			return err
		}
		evidence["subscribers_created"] = evidence["subscribers_created"].(int) + 1
		if numberA == numberB || len(numberA) != 128 || len(numberB) != 128 {
			return errors.New("invalid registered numbers")
		}
		step("two_fresh_profiles_registered")

		if err := expectRefused(func() error { _, e := a.Call("dial", map[string]any{"to": numberB}); return e }); err != nil {
			return err
		}
		if err := expectRefused(func() error { _, e := b.Call("dial", map[string]any{"to": numberA}); return e }); err != nil {
			return err
		}
		step("incoming_disabled_by_default")
		closeAgents()

		peers := []string{numberB, numberA}
		for i, profile := range profiles {
			polPath := filepath.Join(privateDir, "policy.json")
			polBytes, _ := json.Marshal(map[string]any{
				"incoming":      true,
				"allow_unknown": false,
				"allowed":       []string{peers[i]},
				"blocked":       []string{},
			})
			if err := os.WriteFile(polPath, polBytes, 0o600); err != nil {
				return err
			}
			if err := owner("policy", profile, "--policy", polPath); err != nil {
				return err
			}
		}

		a, currentA, err := connect(profiles[0])
		if err != nil {
			return err
		}
		b, currentB, err := connect(profiles[1])
		if err != nil {
			return err
		}
		if currentA != numberA || currentB != numberB {
			return errors.New("numbers did not remain stable")
		}
		step("owner_opt_in_and_stable_numbers")

		type direction struct {
			caller, receiver *handset.Handset
			sender, peer     string
		}
		for _, dir := range []direction{
			{a, b, numberA, numberB},
			{b, a, numberB, numberA},
		} {
			dialRes, err := dir.caller.Call("dial", map[string]any{"to": dir.peer})
			if err != nil {
				return err
			}
			callID, _ := dialRes["call"].(string)
			ringEv, err := dir.receiver.Event("ring", callID)
			if err != nil || ringEv["from"] != dir.sender {
				return errors.New("ring event mismatch")
			}
			if err := expectRefused(func() error {
				_, e := dir.caller.Call("say", map[string]any{"call": callID, "text": "before answer"})
				return e
			}); err != nil {
				return err
			}
			if _, err := dir.receiver.Call("answer", map[string]any{"call": callID}); err != nil {
				return err
			}
			ansEv, err := dir.caller.Event("answer", callID)
			if err != nil || ansEv["from"] != dir.peer {
				return errors.New("answer event mismatch")
			}
			challenge, err := randomHex16()
			if err != nil {
				return err
			}
			if _, err := dir.caller.Call("say", map[string]any{"call": callID, "text": challenge}); err != nil {
				return err
			}
			recEv, err := dir.receiver.Event("say", callID)
			if err != nil || recEv["text"] != challenge || recEv["from"] != dir.sender {
				return errors.New("challenge echo mismatch")
			}
			response := reverseASCII(challenge)
			if _, err := dir.receiver.Call("say", map[string]any{"call": callID, "text": response}); err != nil {
				return err
			}
			recResp, err := dir.caller.Event("say", callID)
			if err != nil || recResp["text"] != response || recResp["from"] != dir.peer {
				return errors.New("response echo mismatch")
			}
			if _, err := dir.caller.Call("hangup", map[string]any{"call": callID}); err != nil {
				return err
			}
			if _, err := dir.receiver.Event("closed", callID); err != nil {
				return err
			}
			if err := expectRefused(func() error {
				_, e := dir.receiver.Call("say", map[string]any{"call": callID, "text": "after hangup"})
				return e
			}); err != nil {
				return err
			}
		}
		step("both_call_directions_encrypted_with_consent_and_hangup")
		closeAgents()

		for _, profile := range profiles {
			if err := owner("revoke", profile); err != nil {
				return err
			}
			revoked[profile] = true
			evidence["subscribers_revoked"] = evidence["subscribers_revoked"].(int) + 1
			candidate, err := handset.Open(binary, profile, roots, endpoint, ca)
			if err != nil {
				return err
			}
			agents = append(agents, candidate)
			paceEnrollment()
			if err := expectRefused(func() error { _, e := candidate.RegisterStrict(); return e }); err != nil {
				return err
			}
			_ = candidate.Close()
			agents = agents[:len(agents)-1]
		}
		step("revoked_profiles_cannot_register")
		evidence["passed"] = true
		return nil
	}()

	if runErr != nil {
		evidence["passed"] = false
		evidence["error"] = "public acceptance failed; review metadata and retained server authority"
		return errors.New("Public acceptance failed; evidence contains no speech or credentials.")
	}
	return nil
}

func main() {
	binary := flag.String("binary", "", "path to comlink binary (required)")
	roots := flag.String("roots", "", "path to roots.json (required)")
	endpoint := flag.String("endpoint", "", "exchange MCP endpoint URL (required)")
	ca := flag.String("ca", "", "optional custom CA certificate path")
	evidence := flag.String("evidence", "", "output evidence JSON file path (must not exist)")
	flag.Parse()

	if *binary == "" || *roots == "" || *endpoint == "" || *evidence == "" {
		fmt.Fprintln(os.Stderr, "usage: two-agents --binary PATH --roots PATH --endpoint URL --evidence PATH [--ca PATH]")
		os.Exit(2)
	}
	if err := runAcceptance(*binary, *roots, *endpoint, *ca, *evidence); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println("PASS: public programmed MCP acceptance (no model calls)")
}
