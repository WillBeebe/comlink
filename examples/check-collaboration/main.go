// Command check-collaboration verifies the five real Nexum examples as an isolated downstream Go module.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/WillBeebe/comlink/examples/policy"
)

const nexumModule = "github.com/WillBeebe/nexum/v3"

var exampleNames = []string{
	"work-bounty",
	"compute-lease",
	"delegation",
	"knowledge-exchange",
	"collective-fund",
}

func classifyExample(name string) policy.CollaborationExample {
	switch name {
	case "work-bounty":
		return policy.CollaborationExampleExWorkBounty
	case "compute-lease":
		return policy.CollaborationExampleExComputeLease
	case "delegation":
		return policy.CollaborationExampleExDelegation
	case "knowledge-exchange":
		return policy.CollaborationExampleExKnowledgeExchange
	case "collective-fund":
		return policy.CollaborationExampleExCollectiveFund
	default:
		return policy.CollaborationExampleExUnknown
	}
}

func findExamplesDir(explicit string) (string, error) {
	if explicit != "" {
		return filepath.Abs(explicit)
	}
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for _, cand := range []string{dir, filepath.Join(dir, "examples")} {
		if _, err := os.Stat(filepath.Join(cand, "work-bounty", "main.go")); err == nil {
			return cand, nil
		}
	}
	return "", errors.New("could not locate Comlink examples directory")
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, in)
	return err
}

func validateNexumSourceJSON(raw []byte) error {
	var meta struct {
		Module struct {
			Path string `json:"Path"`
		} `json:"Module"`
		Replace []any `json:"Replace"`
	}
	if err := json.Unmarshal(raw, &meta); err != nil {
		return err
	}
	verdict, err := policy.EvaluateNexumSource(meta.Module.Path == nexumModule, len(meta.Replace) > 0)
	if err != nil {
		return err
	}
	if verdict.Tag() == policy.SourceVerdictTagSourceReject {
		return errors.New("--nexum-source must be a clean public module with no replacements, not the private Nex checkout")
	}
	return nil
}

func verifyReportOutput(name string, stdout []byte) error {
	trimmed := bytes.TrimLeft(stdout, " \t\r\n")
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	var report map[string]any
	if err := dec.Decode(&report); err != nil {
		return fmt.Errorf("%s: decode JSON output: %w", name, err)
	}
	gotExample, _ := report["example"].(string)
	gotStatus, _ := report["status"].(string)
	verdict, err := policy.EvaluateExampleReport(
		classifyExample(name),
		gotExample == name,
		gotStatus == "accepted",
	)
	if err != nil {
		return err
	}
	if verdict.Tag() == policy.ReportVerdictTagReportReject {
		reason, _ := verdict.ReportRejectReason()
		return fmt.Errorf("%s: %s", name, reason.String())
	}
	return nil
}

func isolatedEnv() []string {
	env := make([]string, 0, len(os.Environ())+2)
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "GOWORK=") || strings.HasPrefix(kv, "GO111MODULE=") {
			continue
		}
		env = append(env, kv)
	}
	return append(env, "GOWORK=off", "GO111MODULE=on")
}

func runCheck(examplesDir, nexumSource string) error {
	goModRaw, err := os.ReadFile(filepath.Join(examplesDir, "go.mod"))
	if err != nil {
		return err
	}
	if nexumSource == "" && strings.Contains(string(goModRaw), "v0.0.0") {
		return errors.New("Nexum release is not pinned yet. Supply --nexum-source for preparation or pin a published version per COLLABORATION.md.")
	}
	env := isolatedEnv()
	tempDir, err := os.MkdirTemp("", "collaboration-check-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tempDir)

	dirs := append(append([]string{}, exampleNames...), filepath.Join("internal", "lab"))
	for _, name := range dirs {
		srcDir := filepath.Join(examplesDir, name)
		dstDir := filepath.Join(tempDir, name)
		if err := os.MkdirAll(dstDir, 0o755); err != nil {
			return err
		}
		entries, err := os.ReadDir(srcDir)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".go") {
				if err := copyFile(filepath.Join(srcDir, entry.Name()), filepath.Join(dstDir, entry.Name())); err != nil {
					return err
				}
			}
		}
	}
	for _, f := range []string{"go.mod", "go.sum"} {
		if err := copyFile(filepath.Join(examplesDir, f), filepath.Join(tempDir, f)); err != nil {
			return err
		}
	}

	if nexumSource != "" {
		cand, err := filepath.EvalSymlinks(nexumSource)
		if err != nil {
			return err
		}
		metaCmd := exec.Command("go", "mod", "edit", "-json")
		metaCmd.Dir = cand
		metaCmd.Env = env
		metaOut, err := metaCmd.Output()
		if err != nil {
			return err
		}
		if err := validateNexumSourceJSON(metaOut); err != nil {
			return err
		}
		repl := exec.Command("go", "mod", "edit", "-replace", nexumModule+"="+cand)
		repl.Dir = tempDir
		repl.Env = env
		if err := repl.Run(); err != nil {
			return err
		}
		candSum, err := os.ReadFile(filepath.Join(cand, "go.sum"))
		if err != nil {
			return err
		}
		sumFile, err := os.OpenFile(filepath.Join(tempDir, "go.sum"), os.O_APPEND|os.O_WRONLY, 0o644)
		if err != nil {
			return err
		}
		_, writeErr := sumFile.Write(candSum)
		closeErr := sumFile.Close()
		if writeErr != nil {
			return writeErr
		}
		if closeErr != nil {
			return closeErr
		}
	}

	for _, args := range [][]string{
		{"mod", "tidy"},
		{"test", "-race", "./..."},
	} {
		cmd := exec.Command("go", args...)
		cmd.Dir = tempDir
		cmd.Env = env
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("go %s failed: %w", strings.Join(args, " "), err)
		}
	}

	for _, name := range exampleNames {
		cmd := exec.Command("go", "run", "./"+name)
		cmd.Dir = tempDir
		cmd.Env = env
		out, err := cmd.Output()
		if err != nil {
			return fmt.Errorf("go run ./%s failed: %w", name, err)
		}
		if err := verifyReportOutput(name, out); err != nil {
			return err
		}
		fmt.Printf("%s: PASS (real Nexum dependency)\n", name)
	}
	fmt.Println("All five examples and their race tests passed as a downstream module.")
	return nil
}

func main() {
	nexumSource := flag.String("nexum-source", "", "approved clean Nexum candidate; only overrides the temporary test module")
	examplesDirFlag := flag.String("examples-dir", "", "path to comlink/examples directory (default: auto-detected)")
	flag.Parse()

	examplesDir, err := findExamplesDir(*examplesDirFlag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "check-collaboration: %v\n", err)
		os.Exit(1)
	}
	if err := runCheck(examplesDir, *nexumSource); err != nil {
		fmt.Fprintf(os.Stderr, "check-collaboration: %v\n", err)
		os.Exit(1)
	}
}
