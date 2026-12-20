// Command switch-scale runs an isolated, inference-free component ramp; never a public API capacity claim.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/WillBeebe/comlink/scripts/policy"
)

type procSample struct {
	rssBytes   int64
	cpuSeconds float64
}

func parseCPUSeconds(raw string) (float64, error) {
	daySeconds := 0.0
	rest := raw
	if d, after, ok := strings.Cut(raw, "-"); ok {
		days, err := strconv.Atoi(d)
		if err != nil {
			return 0, err
		}
		daySeconds = float64(days * 86400)
		rest = after
	}
	var value float64
	for _, part := range strings.Split(rest, ":") {
		n, err := strconv.ParseFloat(part, 64)
		if err != nil {
			return 0, err
		}
		value = value*60 + n
	}
	return daySeconds + value, nil
}

func parseProcessTable(raw string, rootPID int) map[int]procSample {
	type row struct {
		pid, ppid, pgid int
		rssKB           int64
		cpu             float64
	}
	var rows []row
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		pid, err1 := strconv.Atoi(fields[0])
		ppid, err2 := strconv.Atoi(fields[1])
		pgid, err3 := strconv.Atoi(fields[2])
		rssKB, err4 := strconv.ParseInt(fields[3], 10, 64)
		cpu, err5 := parseCPUSeconds(fields[4])
		if err1 != nil || err2 != nil || err3 != nil || err4 != nil || err5 != nil {
			continue
		}
		rows = append(rows, row{pid: pid, ppid: ppid, pgid: pgid, rssKB: rssKB, cpu: cpu})
	}
	descendants := map[int]bool{rootPID: true}
	for {
		changed := false
		for _, r := range rows {
			if descendants[r.ppid] && !descendants[r.pid] {
				descendants[r.pid] = true
				changed = true
			}
		}
		if !changed {
			break
		}
	}
	out := map[int]procSample{}
	for _, r := range rows {
		if descendants[r.pid] || r.pgid == rootPID {
			out[r.pid] = procSample{rssBytes: r.rssKB * 1024, cpuSeconds: r.cpu}
		}
	}
	return out
}

func sampleProcessTree(rootPID int) map[int]procSample {
	raw, err := exec.Command("ps", "-axo", "pid=,ppid=,pgid=,rss=,time=").Output()
	if err != nil {
		return map[int]procSample{}
	}
	return parseProcessTable(string(raw), rootPID)
}

func sha256File(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func parseCounts(raw string) ([]int, error) {
	parts := strings.Split(raw, ",")
	out := make([]int, 0, len(parts))
	for _, p := range parts {
		n, err := strconv.Atoi(strings.TrimSpace(p))
		if err != nil || n <= 0 {
			return nil, fmt.Errorf("invalid count %q", p)
		}
		out = append(out, n)
	}
	return out, nil
}

func runRamp(testBinary, switchPath, codecPath, outDir string, counts []int, rounds, timeoutSec int, maxRSSGiB float64) error {
	if _, err := os.Stat(outDir); err == nil {
		return fmt.Errorf("output directory already exists: %s", outDir)
	}
	if err := os.MkdirAll(filepath.Dir(outDir), 0o755); err != nil {
		return err
	}
	if err := os.Mkdir(outDir, 0o755); err != nil {
		return err
	}

	hashes := map[string]string{}
	for name, path := range map[string]string{
		"test_binary": testBinary,
		"switch":      switchPath,
		"codec":       codecPath,
	} {
		h, err := sha256File(path)
		if err != nil {
			return err
		}
		hashes[name] = h
	}

	maxRSSBytes := int64(maxRSSGiB * 1024 * 1024 * 1024)
	hostPlatform := runtime.GOOS + "-" + runtime.GOARCH

	for _, n := range counts {
		evidencePath := filepath.Join(outDir, fmt.Sprintf("%d.json", n))
		logPath := filepath.Join(outDir, fmt.Sprintf("%d.log", n))
		logFile, err := os.Create(logPath)
		if err != nil {
			return err
		}

		cmd := exec.Command(testBinary, "-test.run=^TestEncryptedSwitchScale$", "-test.v", "-test.timeout=12m")
		cmd.Env = append(os.Environ(),
			fmt.Sprintf("COMLINK_MAX_SESSIONS=%d", n),
			"COMLINK_SWITCH_RPS=1000000",
			"COMLINK_AGENT_RPS=1000000",
			"COMLINK_CALL_RPS=1000000",
			fmt.Sprintf("COMLINK_SCALE_AGENTS=%d", n),
			fmt.Sprintf("COMLINK_SCALE_ROUNDS=%d", rounds),
			"COMLINK_SCALE_EVIDENCE="+evidencePath,
			"COMLINK_TEST_SWITCH="+switchPath,
			"COMLINK_TEST_CODEC="+codecPath,
			"ERL_CRASH_DUMP=/dev/null",
			"ERL_CRASH_DUMP_SECONDS=0",
		)
		cmd.Stdout = logFile
		cmd.Stderr = logFile
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}

		start := time.Now()
		if err := cmd.Start(); err != nil {
			_ = logFile.Close()
			return err
		}
		pid := cmd.Process.Pid
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()

		var peak int64
		cpu := map[int]float64{}
		var stopReason any
		var waitErr error
		finished := false

		ticker := time.NewTicker(time.Second)
	poll:
		for {
			select {
			case waitErr = <-done:
				finished = true
				break poll
			case <-ticker.C:
				rows := sampleProcessTree(pid)
				var totalRSS int64
				for rpid, s := range rows {
					totalRSS += s.rssBytes
					if s.cpuSeconds > cpu[rpid] {
						cpu[rpid] = s.cpuSeconds
					}
				}
				if totalRSS > peak {
					peak = totalRSS
				}
				verdict, err := policy.EvaluateRampSample(peak > maxRSSBytes, time.Since(start) > time.Duration(timeoutSec)*time.Second)
				if err != nil {
					ticker.Stop()
					_ = logFile.Close()
					return err
				}
				switch verdict {
				case policy.RampStopRampStopMemory:
					stopReason = "load-generator host memory boundary"
					break poll
				case policy.RampStopRampStopDeadline:
					stopReason = "benchmark wall deadline"
					break poll
				}
			}
		}
		ticker.Stop()

		if !finished {
			_ = syscall.Kill(-pid, syscall.SIGTERM)
			select {
			case waitErr = <-done:
				finished = true
			case <-time.After(5 * time.Second):
				_ = syscall.Kill(-pid, syscall.SIGKILL)
				waitErr = <-done
				finished = true
			}
		}
		for rpid := range sampleProcessTree(pid) {
			_ = syscall.Kill(rpid, syscall.SIGKILL)
		}
		_ = logFile.Close()

		exitCode := 0
		if waitErr != nil {
			var exitErr *exec.ExitError
			if errors.As(waitErr, &exitErr) {
				exitCode = exitErr.ExitCode()
			} else {
				exitCode = 1
			}
		}

		result := map[string]any{}
		if raw, err := os.ReadFile(evidencePath); err == nil {
			_ = json.Unmarshal(raw, &result)
		}
		totalCPU := 0.0
		for _, secs := range cpu {
			totalCPU += secs
		}
		result["agents"] = n
		result["exit_code"] = exitCode
		result["stop_reason"] = stopReason
		result["wall_s"] = time.Since(start).Seconds()
		result["sampled_peak_combined_rss_bytes"] = peak
		result["sampled_combined_cpu_seconds"] = totalCPU
		result["host"] = hostPlatform
		result["logical_cpus"] = runtime.NumCPU()
		result["artifact_sha256"] = hashes
		result["resource_sampling_seconds"] = 1

		pretty, err := json.MarshalIndent(result, "", "  ")
		if err != nil {
			return err
		}
		if err := os.WriteFile(evidencePath, append(pretty, '\n'), 0o644); err != nil {
			return err
		}
		compact, err := json.Marshal(result)
		if err != nil {
			return err
		}
		fmt.Println(string(compact))

		p99ms, _ := result["p99_ms"].(float64)
		next, err := policy.EvaluateRampStep(exitCode == 0, stopReason != nil, p99ms > 5000)
		if err != nil {
			return err
		}
		if next == policy.RampNextRampHaltFailure {
			break
		}
		if next == policy.RampNextRampHaltLatency {
			fmt.Println("Stopping ramp: encrypted component p99 exceeds the five-second action interval.")
			break
		}
	}
	return nil
}

func main() {
	testBinary := flag.String("test-binary", "", "Compiled Go test binary")
	switchPath := flag.String("switch", "", "Path to comlink_switch escript")
	codecPath := flag.String("codec", "", "Path to comlink-exchange codec binary")
	outDir := flag.String("out", "", "Output directory (must not exist)")
	countsRaw := flag.String("counts", "4096,16384,65536,262144,524288,1000000", "Comma-separated agent counts")
	rounds := flag.Int("rounds", 10, "Rounds per scale step")
	timeoutSec := flag.Int("timeout", 180, "Wall timeout per scale step in seconds")
	maxRSSGiB := flag.Float64("max-rss-gib", 6.0, "Host RSS boundary in GiB")
	flag.Parse()

	if *testBinary == "" || *switchPath == "" || *codecPath == "" || *outDir == "" {
		fmt.Fprintln(os.Stderr, "usage: switch-scale --test-binary PATH --switch PATH --codec PATH --out DIR")
		os.Exit(2)
	}
	counts, err := parseCounts(*countsRaw)
	if err != nil {
		fmt.Fprintf(os.Stderr, "switch-scale: %v\n", err)
		os.Exit(2)
	}
	if err := runRamp(*testBinary, *switchPath, *codecPath, *outDir, counts, *rounds, *timeoutSec, *maxRSSGiB); err != nil {
		fmt.Fprintf(os.Stderr, "switch-scale: %v\n", err)
		os.Exit(1)
	}
}
