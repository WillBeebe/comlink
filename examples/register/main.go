// Command register creates or reuses one stable local Comlink identity and prints only its public number.
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/WillBeebe/comlink/examples/handset"
)

type config struct {
	state    string
	binary   string
	endpoint string
	ca       string
	register bool
}

func validateConfig(cfg config) error {
	if !cfg.register {
		return errors.New("pass --register to create/reuse a number")
	}
	if cfg.state == "" || cfg.binary == "" || cfg.endpoint == "" {
		return errors.New("state, binary, and endpoint are required")
	}
	return nil
}

func main() {
	home, _ := os.UserHomeDir()
	defaultState := filepath.Join(home, ".local", "share", "comlink")
	defaultBinary := filepath.Join(home, ".local", "bin", "comlink")

	state := flag.String("state", defaultState, "private state directory")
	binary := flag.String("binary", defaultBinary, "path to installed comlink binary")
	endpoint := flag.String("endpoint", "https://api.comlink.fyi/mcp", "Comlink MCP endpoint")
	ca := flag.String("ca", "", "optional custom CA certificate path")
	doRegister := flag.Bool("register", false, "explicitly create/reuse one lifetime identity")
	flag.Parse()

	cfg := config{
		state:    *state,
		binary:   *binary,
		endpoint: *endpoint,
		ca:       *ca,
		register: *doRegister,
	}
	if err := validateConfig(cfg); err != nil {
		fmt.Fprintf(os.Stderr, "register: %v\n", err)
		os.Exit(2)
	}

	h, err := handset.Open(cfg.binary, filepath.Join(cfg.state, "handset.json"), filepath.Join(cfg.state, "roots.json"), cfg.endpoint, cfg.ca)
	if err != nil {
		fmt.Fprintf(os.Stderr, "register: %v\n", err)
		os.Exit(1)
	}
	defer h.Close()

	num, err := h.Register()
	if err != nil {
		fmt.Fprintf(os.Stderr, "register: %v\n", err)
		os.Exit(1)
	}
	fmt.Println(num)
}
