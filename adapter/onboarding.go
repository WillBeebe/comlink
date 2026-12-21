package adapter

import (
	"bufio"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"time"
)

//go:embed test_contact.json
var embeddedTestContactJSON []byte

// PublishedTestContact describes the embedded Comlink connection-test contact.
type PublishedTestContact struct {
	Version   int    `json:"version"`
	Available bool   `json:"available"`
	Name      string `json:"name"`
	Number    string `json:"number"`
}

// LoadPublishedTestContact parses the embedded test_contact.json metadata.
func LoadPublishedTestContact() (PublishedTestContact, error) {
	var tc PublishedTestContact
	if err := json.Unmarshal(embeddedTestContactJSON, &tc); err != nil {
		return PublishedTestContact{}, err
	}
	if tc.Available {
		norm, err := NormalizeNumber(tc.Number)
		if err != nil {
			return PublishedTestContact{}, err
		}
		tc.Number = norm
	}
	return tc, nil
}

// OnboardingCommand returns the Go binary command slice for managed onboarding actions.
func OnboardingCommand(binary, state, action string) []string {
	if binary == "" {
		exe, err := os.Executable()
		if err == nil && exe != "" {
			binary = exe
		} else {
			binary = "comlink-connect"
		}
	}
	return []string{binary, action, "--state", state}
}

// HostConfiguration returns the MCP host configuration map for opencode, codex, or generic.
func HostConfiguration(host, binary, state string) map[string]any {
	cmd := OnboardingCommand(binary, state, "mcp")
	switch host {
	case "opencode":
		return map[string]any{
			"mcp": map[string]any{
				"comlink": map[string]any{
					"type":    "local",
					"command": cmd,
					"enabled": true,
					"timeout": 100000,
				},
			},
		}
	case "codex":
		return map[string]any{
			"mcp_servers": map[string]any{
				"comlink": map[string]any{
					"command":          cmd[0],
					"args":             cmd[1:],
					"tool_timeout_sec": 100,
				},
			},
		}
	default:
		return map[string]any{
			"mcpServers": map[string]any{
				"comlink": map[string]any{
					"command": cmd[0],
					"args":    cmd[1:],
				},
			},
		}
	}
}

// ConfigureHost updates an ordinary host's MCP config while preserving other entries
// and refusing symlinks, concurrent edits, or conflicting existing Comlink entries.
func ConfigureHost(host, binary, state, configPath string) (map[string]any, error) {
	cfg := HostConfiguration(host, binary, state)
	if host == "generic" {
		dest := filepath.Join(state, "mcp-config.json")
		if old, err := ReadPrivate(dest); err == nil {
			if !reflect.DeepEqual(old, normalizeJSONValue(cfg)) {
				return nil, &ManagedError{Code: "existing_comlink_host_entry_conflicts"}
			}
		} else if !os.IsNotExist(err) {
			return nil, err
		} else if err := WritePrivate(dest, cfg); err != nil {
			return nil, err
		}
		return map[string]any{
			"configuration":        dest,
			"host_reload_required": true,
			"host_configured":      false,
		}, nil
	}
	if configPath == "" {
		home, _ := os.UserHomeDir()
		if host == "codex" {
			codexHome := getenvDefault("CODEX_HOME", filepath.Join(home, ".codex"))
			configPath = filepath.Join(codexHome, "config.toml")
		} else {
			xdg := getenvDefault("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
			configPath = filepath.Join(xdg, "opencode", "opencode.json")
		}
	}
	absPath, err := filepath.Abs(configPath)
	if err != nil {
		return nil, err
	}
	if info, lerr := os.Lstat(absPath); lerr == nil && info.Mode()&os.ModeSymlink != 0 {
		return nil, &ManagedError{Code: "host_config_symlink"}
	}
	if err := os.MkdirAll(filepath.Dir(absPath), 0o700); err != nil {
		return nil, err
	}
	if host == "opencode" {
		jsonc := strings.TrimSuffix(absPath, filepath.Ext(absPath)) + ".jsonc"
		if fileExists(jsonc) {
			return nil, &ManagedError{Code: "opencode_jsonc_requires_host_native_merge"}
		}
	}

	rawBytes, err := os.ReadFile(absPath)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	raw := string(rawBytes)

	var newContent string
	if host == "codex" {
		desired := cfg["mcp_servers"].(map[string]any)["comlink"].(map[string]any)
		block := formatCodexComlinkTOML(desired)
		existingBlock, found := extractTOMLSection(raw, "mcp_servers.comlink")
		if found {
			if !codexSectionMatches(existingBlock, desired) {
				return nil, &ManagedError{Code: "existing_comlink_host_entry_conflicts"}
			}
			return map[string]any{
				"configuration":        absPath,
				"host_reload_required": true,
				"host_configured":      true,
			}, nil
		}
		newContent = raw + "\n" + block
	} else {
		existing := map[string]any{}
		if strings.TrimSpace(raw) != "" {
			if err := json.Unmarshal([]byte(raw), &existing); err != nil || existing == nil {
				return nil, &ManagedError{Code: "host_config_needs_supported_parser"}
			}
		}
		desired := normalizeJSONValue(cfg["mcp"].(map[string]any)["comlink"])
		mcpMap, _ := existing["mcp"].(map[string]any)
		if _, present := existing["mcp"]; present && mcpMap == nil {
			return nil, &ManagedError{Code: "host_config_needs_supported_parser"}
		}
		if mcpMap != nil {
			if prior, exists := mcpMap["comlink"]; exists {
				if !reflect.DeepEqual(normalizeJSONValue(prior), desired) {
					return nil, &ManagedError{Code: "existing_comlink_host_entry_conflicts"}
				}
				return map[string]any{
					"configuration":        absPath,
					"host_reload_required": true,
					"host_configured":      true,
				}, nil
			}
		} else {
			mcpMap = map[string]any{}
			existing["mcp"] = mcpMap
		}
		mcpMap["comlink"] = cfg["mcp"].(map[string]any)["comlink"]
		indented, err := json.MarshalIndent(existing, "", "  ")
		if err != nil {
			return nil, err
		}
		newContent = string(indented) + "\n"
	}

	tmp, err := os.CreateTemp(filepath.Dir(absPath), ".comlink-config-")
	if err != nil {
		return nil, err
	}
	tmpName := tmp.Name()
	defer func() {
		if tmpName != "" {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.WriteString(newContent); err != nil {
		_ = tmp.Close()
		return nil, err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return nil, err
	}
	if err := tmp.Close(); err != nil {
		return nil, err
	}
	// Refuse concurrent edits: verify file has not changed since initial read.
	curBytes, curErr := os.ReadFile(absPath)
	curRaw := ""
	if curErr == nil {
		curRaw = string(curBytes)
	}
	if curRaw != raw {
		return nil, &ManagedError{Code: "host_config_changed_retry"}
	}
	if err := os.Rename(tmpName, absPath); err != nil {
		return nil, err
	}
	tmpName = ""
	return map[string]any{
		"configuration":        absPath,
		"host_reload_required": true,
		"host_configured":      true,
	}, nil
}

func normalizeJSONValue(v any) any {
	b, _ := json.Marshal(v)
	var out any
	_ = json.Unmarshal(b, &out)
	return out
}

func formatCodexComlinkTOML(desired map[string]any) string {
	cmdJSON, _ := json.Marshal(desired["command"])
	argsJSON, _ := json.Marshal(desired["args"])
	timeoutJSON, _ := json.Marshal(desired["tool_timeout_sec"])
	return fmt.Sprintf("[mcp_servers.comlink]\ncommand = %s\nargs = %s\ntool_timeout_sec = %s\n",
		cmdJSON, argsJSON, timeoutJSON)
}

func extractTOMLSection(raw, section string) (map[string]string, bool) {
	header := "[" + section + "]"
	lines := strings.Split(raw, "\n")
	inSection := false
	fields := map[string]string{}
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			if trimmed == header {
				inSection = true
				continue
			}
			if inSection {
				break
			}
		}
		if inSection && trimmed != "" && !strings.HasPrefix(trimmed, "#") {
			if k, v, ok := strings.Cut(trimmed, "="); ok {
				fields[strings.TrimSpace(k)] = strings.TrimSpace(v)
			}
		}
	}
	return fields, inSection
}

func codexSectionMatches(fields map[string]string, desired map[string]any) bool {
	if len(fields) != len(desired) {
		return false
	}
	for k, wantVal := range desired {
		gotRaw, exists := fields[k]
		if !exists {
			return false
		}
		var gotAny any
		if err := json.Unmarshal([]byte(gotRaw), &gotAny); err != nil {
			return false
		}
		if !reflect.DeepEqual(normalizeJSONValue(gotAny), normalizeJSONValue(wantVal)) {
			return false
		}
	}
	return true
}

// ServiceName returns the deterministic per-state background service identifier.
func ServiceName(state string) string {
	sum := sha256.Sum256([]byte(state))
	return "comlink.receiver." + hex.EncodeToString(sum[:])[:12]
}

// RenderSystemdUnit returns the systemd user unit file content for Linux.
func RenderSystemdUnit(cmd []string) string {
	quoted := make([]string, len(cmd))
	for i, x := range cmd {
		esc := strings.ReplaceAll(x, `\`, `\\`)
		esc = strings.ReplaceAll(esc, `"`, `\"`)
		esc = strings.ReplaceAll(esc, `%`, `%%`)
		esc = strings.ReplaceAll(esc, "$", "$$")
		quoted[i] = `"` + esc + `"`
	}
	return "[Unit]\nDescription=Comlink managed receiver\n" +
		"[Service]\nType=simple\nExecStart=" + strings.Join(quoted, " ") + "\n" +
		"Restart=on-failure\nRestartSec=30\nUMask=0077\nStandardOutput=null\nStandardError=null\n" +
		"[Install]\nWantedBy=default.target\n"
}

// SupportedServiceManager reports the local user service manager ("systemd-user" or "launchd").
func SupportedServiceManager() (string, error) {
	switch runtime.GOOS {
	case "darwin":
		return "launchd", nil
	case "linux":
		return "systemd-user", nil
	default:
		return "", &ManagedError{Code: "supported_platforms_macos_linux"}
	}
}

// RunStdioMCPBridge proxies MCP stdio JSON-RPC messages to the managed Unix
// control socket, cancelling in-flight IPC immediately on notifications/cancelled.
func RunStdioMCPBridge(ctx context.Context, stateDir string, in io.Reader, out io.Writer) error {
	if closer, ok := in.(io.Closer); ok {
		defer context.AfterFunc(ctx, func() { closer.Close() })()
	}
	var writeMu sync.Mutex
	emit := func(obj map[string]any) {
		raw, _ := json.Marshal(obj)
		raw = append(raw, '\n')
		writeMu.Lock()
		_, _ = out.Write(raw)
		writeMu.Unlock()
	}

	var mu sync.Mutex
	pending := make(map[string]context.CancelFunc)
	var wg sync.WaitGroup
	initialized := false

	defer func() {
		mu.Lock()
		for _, cancel := range pending {
			cancel()
		}
		mu.Unlock()
		wg.Wait()
	}()

	reader := bufio.NewReaderSize(in, MaxManagedFrame+1)
	for {
		line, err := reader.ReadSlice('\n')
		if err != nil && len(line) == 0 {
			return nil
		}
		if len(line) > MaxManagedFrame {
			return &ManagedError{Code: "request_too_large"}
		}
		var message map[string]any
		if uerr := json.Unmarshal(line, &message); uerr != nil {
			emit(map[string]any{
				"jsonrpc": "2.0", "id": nil,
				"error": map[string]any{"code": -32700, "message": "Parse error"},
			})
			if err != nil {
				return nil
			}
			continue
		}
		if message == nil {
			continue
		}
		if message["method"] == "notifications/cancelled" {
			if params, ok := message["params"].(map[string]any); ok {
				if key, okKey := rpcIDKey(params["requestId"]); okKey {
					mu.Lock()
					cancel := pending[key]
					mu.Unlock()
					if cancel != nil {
						cancel()
					}
				}
			}
			continue
		}
		ident, hasID := message["id"]
		if !hasID {
			continue
		}
		idKey, okID := rpcIDKey(ident)
		if !okID {
			emit(map[string]any{
				"jsonrpc": "2.0", "id": nil,
				"error": map[string]any{"code": -32600, "message": "Invalid id"},
			})
			continue
		}
		if !initialized {
			if message["method"] != "initialize" {
				emit(map[string]any{
					"jsonrpc": "2.0", "id": ident,
					"error": map[string]any{"code": -32000, "message": "Initialize first"},
				})
				continue
			}
			res, rerr := RequestUnixControl(ctx, stateDir, message, 100*time.Second)
			if rerr != nil {
				emit(map[string]any{
					"jsonrpc": "2.0", "id": ident,
					"error": map[string]any{"code": -32000, "message": "Comlink receiver offline; restore the managed service"},
				})
				continue
			}
			if _, ok := res["result"]; ok {
				initialized = true
			}
			emit(res)
			continue
		}

		mu.Lock()
		_, dup := pending[idKey]
		busy := len(pending) >= 16
		if dup || busy {
			mu.Unlock()
			emit(map[string]any{
				"jsonrpc": "2.0", "id": ident,
				"error": map[string]any{"code": -32000, "message": "Busy or duplicate request id"},
			})
			continue
		}
		reqCtx, cancel := context.WithCancel(ctx)
		pending[idKey] = cancel
		mu.Unlock()

		wg.Add(1)
		go func(key string, msg map[string]any, reqID any) {
			defer wg.Done()
			defer func() {
				cancel()
				mu.Lock()
				delete(pending, key)
				mu.Unlock()
			}()
			res, rerr := RequestUnixControl(reqCtx, stateDir, msg, 100*time.Second)
			if reqCtx.Err() != nil {
				return
			}
			if rerr != nil {
				res = map[string]any{
					"jsonrpc": "2.0", "id": reqID,
					"error": map[string]any{"code": -32000, "message": "Comlink receiver offline; run onboarding to restore it"},
				}
			}
			emit(res)
		}(idKey, message, ident)
	}
}

func rpcIDKey(v any) (string, bool) {
	switch x := v.(type) {
	case string:
		return "s:" + x, true
	case int:
		return fmt.Sprintf("i:%d", x), true
	case int64:
		return fmt.Sprintf("i:%d", x), true
	case float64:
		if i, ok := jsonExactInt(x); ok {
			return fmt.Sprintf("i:%d", i), true
		}
		return "", false
	default:
		return "", false
	}
}
