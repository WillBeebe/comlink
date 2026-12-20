// Command comlink-bank hosts a multi-endpoint bank of isolated Comlink MCP handsets
// connected over HTTP /mcp to a real Go exchange.Gateway and Elixir/OTP comlink_switch.
// Used by multi-agent collaboration experiments so 50, 100, and 1,000 distinct handset
// identities operate real encrypted circuits and endpoint ProtocolV3Stores without
// spawning 1,000 separate OS processes. Zero speech is persisted to disk.
package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/WillBeebe/comlink/handset"
	"github.com/WillBeebe/comlink/internal/exchange"
	"github.com/WillBeebe/comlink/internal/handsetmcp"
	"github.com/WillBeebe/comlink/internal/nexumtools"

	"github.com/WillBeebe/nexum/v3/circuit"
	"github.com/WillBeebe/nexum/v3/nex"
	"github.com/WillBeebe/nexum/v3/session"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type liveClientTransport struct {
	mcp.Transport
	onEvent func(handset.LiveEvent)
}

func (t liveClientTransport) Connect(ctx context.Context) (mcp.Connection, error) {
	c, err := t.Transport.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return &liveClientConn{Connection: c, onEvent: t.onEvent}, nil
}

type liveClientConn struct {
	mcp.Connection
	onEvent func(handset.LiveEvent)
	seq     uint64
}

func (c *liveClientConn) Read(ctx context.Context) (jsonrpc.Message, error) {
	for {
		msg, err := c.Connection.Read(ctx)
		if err != nil {
			return nil, err
		}
		r, ok := msg.(*jsonrpc.Request)
		if !ok || r.Method != handset.EventNotification {
			return msg, nil
		}
		var ev handset.LiveEvent
		if r.ID.IsValid() || json.Unmarshal(r.Params, &ev) != nil || ev.Version != 1 || ev.Seq != c.seq+1 {
			return nil, errors.New("invalid or unordered live event")
		}
		c.seq = ev.Seq
		c.onEvent(ev)
	}
}

type endpointSlot struct {
	mu          sync.Mutex
	agentID     string
	number      string
	pub         nex.Public
	cfg         handset.Config
	profilePath string
	cancelSrv   context.CancelFunc
	client      *mcp.ClientSession
	events      chan handset.LiveEvent
	overflows   atomic.Int64
}

type bankStats struct {
	RegisteredCalls          atomic.Int64
	Dials                    atomic.Int64
	Answers                  atomic.Int64
	Rejects                  atomic.Int64
	Hangups                  atomic.Int64
	SayCalls                 atomic.Int64
	AgreementOpens           atomic.Int64
	AgreementApplies         atomic.Int64
	AgreementViews           atomic.Int64
	AgreementReconciles      atomic.Int64
	SwitchAcceptedPackets    atomic.Int64
	Reconnects               atomic.Int64
	EventQueueOverflows      atomic.Int64
	WirePlaintextCanaryLeaks atomic.Int64
}

func readClockHeight(clockFile string) uint64 {
	if clockFile == "" {
		return 1
	}
	raw, err := os.ReadFile(clockFile)
	if err != nil {
		return 1
	}
	var parsed struct {
		Height uint64 `json:"height"`
	}
	if json.Unmarshal(raw, &parsed) != nil || parsed.Height == 0 {
		return 1
	}
	return parsed.Height
}

func formatBase36Number(prefix string, idx int) string {
	const alphabet = "0123456789abcdefghijklmnopqrstuvwxyz"
	var tail [120]byte
	for i := range tail {
		tail[i] = '0'
	}
	n := idx
	pos := 119
	for n > 0 && pos >= 0 {
		tail[pos] = alphabet[n%36]
		n /= 36
		pos--
	}
	// Make trailing pattern distinct per agent index while strictly base36 128-char.
	fill := alphabet[idx%36]
	for i := 0; i < 112; i++ {
		tail[i] = fill
	}
	return prefix + string(tail[:])
}

func loadAgentIDs(agentsJSON, agentsFile string) ([]string, error) {
	if agentsJSON != "" && agentsFile != "" {
		return nil, errors.New("specify only one of --agents-json or --agents-file")
	}
	var raw []byte
	switch {
	case agentsFile != "":
		b, err := os.ReadFile(agentsFile)
		if err != nil {
			return nil, fmt.Errorf("read --agents-file: %w", err)
		}
		raw = b
	case agentsJSON != "":
		raw = []byte(agentsJSON)
	default:
		return nil, errors.New("one of --agents-json or --agents-file is required")
	}
	var agentIDs []string
	if err := json.Unmarshal(raw, &agentIDs); err != nil {
		return nil, fmt.Errorf("parse agent list JSON: %w", err)
	}
	if len(agentIDs) == 0 {
		return nil, errors.New("agent list must not be empty")
	}
	seen := make(map[string]struct{}, len(agentIDs))
	for _, id := range agentIDs {
		if id == "" {
			return nil, errors.New("agent ID must not be empty")
		}
		if _, dup := seen[id]; dup {
			return nil, fmt.Errorf("duplicate agent ID %q", id)
		}
		seen[id] = struct{}{}
	}
	return agentIDs, nil
}

func main() {
	stateDir := flag.String("state-dir", "", "private 0700 directory for endpoint profiles and agreement stores")
	switchPath := flag.String("switch", "", "absolute path to compiled Elixir comlink_switch escript")
	codecPath := flag.String("codec", "", "absolute path to compiled comlink binary")
	clockFile := flag.String("clock-file", "", "read-only trusted host clock.json path")
	agentListJSON := flag.String("agents-json", "", "JSON array of agent IDs to enroll")
	agentListFile := flag.String("agents-file", "", "path to JSON file containing array of agent IDs to enroll (avoids OS ARG_MAX limits at 1,000–10,000+ handsets)")
	canaryMarker := flag.String("speech-canary", "", "ephemeral canary marker to verify never appears in plaintext on switch wire")
	flag.Parse()

	if *stateDir == "" || *switchPath == "" || *codecPath == "" || (*agentListJSON == "" && *agentListFile == "") {
		fmt.Fprintln(os.Stderr, "required: --state-dir --switch --codec (--agents-json or --agents-file)")
		os.Exit(1)
	}
	agentIDs, err := loadAgentIDs(*agentListJSON, *agentListFile)
	if err != nil {
		fmt.Fprintln(os.Stderr, "invalid agent list:", err)
		os.Exit(1)
	}
	if err := os.MkdirAll(filepath.Join(*stateDir, "profiles"), 0700); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	// Configure switch session & rate headroom for up to 2,048 concurrent sessions.
	_ = os.Setenv("ERL_CRASH_DUMP_SECONDS", "0")
	if os.Getenv("COMLINK_MAX_SESSIONS") == "" {
		_ = os.Setenv("COMLINK_MAX_SESSIONS", "4096")
	}
	if os.Getenv("COMLINK_SWITCH_RPS") == "" {
		_ = os.Setenv("COMLINK_SWITCH_RPS", "16384")
	}
	if os.Getenv("COMLINK_AGENT_RPS") == "" {
		_ = os.Setenv("COMLINK_AGENT_RPS", "2000")
	}
	if os.Getenv("COMLINK_CALL_RPS") == "" {
		_ = os.Setenv("COMLINK_CALL_RPS", "2000")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Load or create trial Mother root so restarts within the same trial preserve endpoint credentials!
	var mother circuit.Identity
	motherPath := filepath.Join(*stateDir, "mother.key")
	if rawM, err := os.ReadFile(motherPath); err == nil {
		_ = json.Unmarshal(rawM, &mother)
	} else {
		var merr error
		mother, merr = circuit.NewIdentity()
		if merr != nil {
			fmt.Fprintln(os.Stderr, merr)
			os.Exit(1)
		}
		mBytes, _ := json.Marshal(mother)
		_ = os.WriteFile(motherPath, mBytes, 0600)
	}
	motherPub, _ := mother.Public()
	roots := map[string]string{"mother00": base64.StdEncoding.EncodeToString(motherPub.Signing)}

	gw, err := exchange.New(ctx, *switchPath, *codecPath, roots)
	if err != nil {
		fmt.Fprintln(os.Stderr, "exchange.New:", err)
		os.Exit(1)
	}
	defer gw.Close()

	var stats bankStats
	exchangeToken := circuit.RandomID() + circuit.RandomID()
	canaryBytes := []byte(*canaryMarker)

	maxSess := max(4096, len(agentIDs)*2)
	limits := exchange.DefaultPublicRateLimits()
	limits.MaxSessions = maxSess
	limits.MaxPeerSessions = maxSess
	limits.TotalRPS = 100000
	limits.MCPRPS = 100000
	limits.PeerRPS = 100000
	limits.AgentRPS = 100000
	limits.InitializeRPS = 50000
	limits.InitializePeerRPS = 50000
	limits.MaxInitializations = maxSess
	limits.MaxPeerInitializations = maxSess
	limits.MaxRequests = maxSess
	limits.MaxPeerRequests = maxSess
	baseHandler, err := gw.HandlerWithLimits(exchangeToken, limits)
	if err != nil {
		fmt.Fprintln(os.Stderr, "HandlerWithLimits:", err)
		os.Exit(1)
	}
	// Ephemeral wire check: inspects raw HTTP POST bytes arriving at exchange.Gateway in RAM only
	// (never stored!) to prove the exchange never receives plaintext speech!
	wireGuard := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && len(canaryBytes) > 0 && r.Body != nil {
			body, err := io.ReadAll(io.LimitReader(r.Body, 512*1024))
			_ = r.Body.Close()
			if err == nil {
				if bytes.Contains(body, canaryBytes) {
					stats.WirePlaintextCanaryLeaks.Add(1)
				}
				r.Body = io.NopCloser(bytes.NewReader(body))
			}
		}
		baseHandler.ServeHTTP(w, r)
	})
	gwHTTP := httptest.NewServer(wireGuard)
	defer gwHTTP.Close()

	heightFn := func() uint64 { return readClockHeight(*clockFile) }
	slots := make(map[string]*endpointSlot, len(agentIDs))

	attachSlot := func(s *endpointSlot) error {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.client != nil {
			_ = s.client.Close()
			s.client = nil
		}
		if s.cancelSrv != nil {
			s.cancelSrv()
		}
		sctx, scancel := context.WithCancel(ctx)
		s.cancelSrv = scancel
		s.events = make(chan handset.LiveEvent, 256)

		cTrans, sTrans := mcp.NewInMemoryTransports()
		go func(cfg handset.Config, prof string) {
			_ = handsetmcp.ServeTransportWithOptions(sctx, cfg, gwHTTP.URL+"/mcp", exchangeToken, "", sTrans, handsetmcp.ServeOptions{
				Packs: []handsetmcp.ToolPack{nexumtools.New(heightFn)},
			}, prof)
		}(s.cfg, s.profilePath)

		mc := mcp.NewClient(&mcp.Implementation{Name: "comlink-agent-" + s.agentID, Version: "1.0"}, &mcp.ClientOptions{
			Capabilities: handset.RuntimeCapabilities(),
		})
		sess, err := mc.Connect(sctx, liveClientTransport{
			Transport: cTrans,
			onEvent: func(ev handset.LiveEvent) {
				select {
				case s.events <- ev:
				default:
					s.overflows.Add(1)
					stats.EventQueueOverflows.Add(1)
				}
			},
		}, nil)
		if err != nil {
			scancel()
			return err
		}
		s.client = sess
		return nil
	}

	rosterOut := make(map[string]map[string]any, len(agentIDs))
	for i, agID := range agentIDs {
		profPath := filepath.Join(*stateDir, "profiles", agID+".json")
		var cfg handset.Config
		if rawP, err := os.ReadFile(profPath); err == nil {
			if err := json.Unmarshal(rawP, &cfg); err != nil {
				fmt.Fprintln(os.Stderr, "corrupt profile:", err)
				os.Exit(1)
			}
		} else {
			id, err := circuit.NewIdentity()
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			pub, _ := id.Public()
			num := formatBase36Number("mother00", i+1)
			cred, err := circuit.Mint(mother, num, pub)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			cfg = handset.Config{Identity: id, Credential: cred, Roots: roots}
			rawCfg, _ := json.Marshal(cfg)
			if err := os.WriteFile(profPath, rawCfg, 0600); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
		}
		pub, _ := cfg.Identity.Public()
		slot := &endpointSlot{
			agentID:     agID,
			number:      cfg.Credential.Number,
			pub:         pub,
			cfg:         cfg,
			profilePath: profPath,
		}
		if err := attachSlot(slot); err != nil {
			fmt.Fprintln(os.Stderr, "attach handset:", err)
			os.Exit(1)
		}
		slots[agID] = slot
		rosterOut[agID] = map[string]any{
			"agent_id":   agID,
			"number":     slot.number,
			"public_id":  pub.ID(),
			"public_key": pub,
		}
	}

	apiToken := circuit.RandomID()
	mux := http.NewServeMux()

	authOK := func(w http.ResponseWriter, r *http.Request) bool {
		if r.Header.Get("Authorization") != "Bearer "+apiToken {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return false
		}
		return true
	}

	mux.HandleFunc("/roster", func(w http.ResponseWriter, r *http.Request) {
		if !authOK(w, r) {
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"roster": rosterOut})
	})

	mux.HandleFunc("/mcp-tool", func(w http.ResponseWriter, r *http.Request) {
		if !authOK(w, r) {
			return
		}
		var req struct {
			AgentID   string         `json:"agent_id"`
			Tool      string         `json:"tool"`
			Arguments map[string]any `json:"arguments"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		slot, ok := slots[req.AgentID]
		if !ok {
			http.Error(w, "unknown agent_id", http.StatusNotFound)
			return
		}
		slot.mu.Lock()
		cli := slot.client
		slot.mu.Unlock()
		if cli == nil {
			http.Error(w, "endpoint disconnected", http.StatusServiceUnavailable)
			return
		}

		res, err := cli.CallTool(r.Context(), &mcp.CallToolParams{Name: req.Tool, Arguments: req.Arguments})
		if err != nil {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"is_error": true, "transport_error": err.Error()})
			return
		}
		switch req.Tool {
		case "register":
			if !res.IsError {
				stats.RegisteredCalls.Add(1)
			}
		case "dial":
			stats.Dials.Add(1)
		case "answer":
			stats.Answers.Add(1)
		case "reject":
			stats.Rejects.Add(1)
		case "hangup":
			stats.Hangups.Add(1)
		case "say":
			stats.SayCalls.Add(1)
		case "agreement_open":
			stats.AgreementOpens.Add(1)
		case "agreement_apply":
			stats.AgreementApplies.Add(1)
		case "agreement_view":
			stats.AgreementViews.Add(1)
		case "agreement_reconcile":
			stats.AgreementReconciles.Add(1)
		}

		var structured any
		if res.StructuredContent != nil {
			structured = res.StructuredContent
			rawS, _ := json.Marshal(structured)
			if bytes.Contains(rawS, []byte(`"switch_accepted"`)) {
				stats.SwitchAcceptedPackets.Add(1)
			}
		} else {
			for _, c := range res.Content {
				if tc, ok := c.(*mcp.TextContent); ok {
					_ = json.Unmarshal([]byte(tc.Text), &structured)
				}
			}
		}
		var errText string
		if res.IsError {
			for _, c := range res.Content {
				if tc, ok := c.(*mcp.TextContent); ok && tc.Text != "" {
					errText = tc.Text
					break
				}
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"is_error":   res.IsError,
			"error_text": errText,
			"result":     structured,
		})
	})

	mux.HandleFunc("/wait-event", func(w http.ResponseWriter, r *http.Request) {
		if !authOK(w, r) {
			return
		}
		var req struct {
			AgentID   string `json:"agent_id"`
			CallID    string `json:"call_id"`
			EventType string `json:"event_type"`
			TimeoutMs int    `json:"timeout_ms"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		slot, ok := slots[req.AgentID]
		if !ok {
			http.Error(w, "unknown agent_id", http.StatusNotFound)
			return
		}
		dur := time.Duration(req.TimeoutMs) * time.Millisecond
		if dur <= 0 {
			dur = 5 * time.Second
		}
		tm := time.NewTimer(dur)
		defer tm.Stop()
		var unmatched []handset.LiveEvent
		defer func() {
			// Re-queue non-matching events for other concurrent or later calls!
			for _, u := range unmatched {
				select {
				case slot.events <- u:
				default:
				}
			}
		}()
		for {
			select {
			case ev := <-slot.events:
				if (req.CallID == "" || ev.Call == req.CallID) && (req.EventType == "" || ev.Type == req.EventType) {
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{"found": true, "event": ev})
					return
				}
				unmatched = append(unmatched, ev)
			case <-tm.C:
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"found": false})
				return
			case <-r.Context().Done():
				return
			}
		}
	})

	mux.HandleFunc("/disconnect-endpoint", func(w http.ResponseWriter, r *http.Request) {
		if !authOK(w, r) {
			return
		}
		var req struct {
			AgentID string `json:"agent_id"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		slot, ok := slots[req.AgentID]
		if !ok {
			http.Error(w, "unknown agent_id", http.StatusNotFound)
			return
		}
		slot.mu.Lock()
		if slot.client != nil {
			_ = slot.client.Close()
			slot.client = nil
		}
		if slot.cancelSrv != nil {
			slot.cancelSrv()
			slot.cancelSrv = nil
		}
		slot.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"disconnected": true})
	})

	mux.HandleFunc("/reconnect-endpoint", func(w http.ResponseWriter, r *http.Request) {
		if !authOK(w, r) {
			return
		}
		var req struct {
			AgentID string `json:"agent_id"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		slot, ok := slots[req.AgentID]
		if !ok {
			http.Error(w, "unknown agent_id", http.StatusNotFound)
			return
		}
		if err := attachSlot(slot); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		stats.Reconnects.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"reconnected": true, "number": slot.number})
	})

	mux.HandleFunc("/export-bundle", func(w http.ResponseWriter, r *http.Request) {
		if !authOK(w, r) {
			return
		}
		var req struct {
			AgentID    string `json:"agent_id"`
			ProtocolID string `json:"protocol_id"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		slot, ok := slots[req.AgentID]
		if !ok {
			http.Error(w, "unknown agent_id", http.StatusNotFound)
			return
		}
		sess, err := session.Open(slot.profilePath, slot.cfg.Identity, slot.number)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		bundle, err := sess.ExportBundle(req.ProtocolID)
		if err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"bundle": bundle})
	})

	mux.HandleFunc("/stats", func(w http.ResponseWriter, r *http.Request) {
		if !authOK(w, r) {
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"enrolled_handsets":           len(slots),
			"registered_calls":            stats.RegisteredCalls.Load(),
			"dials":                       stats.Dials.Load(),
			"answers":                     stats.Answers.Load(),
			"rejects":                     stats.Rejects.Load(),
			"hangups":                     stats.Hangups.Load(),
			"say_calls":                   stats.SayCalls.Load(),
			"agreement_opens":             stats.AgreementOpens.Load(),
			"agreement_applies":           stats.AgreementApplies.Load(),
			"agreement_views":             stats.AgreementViews.Load(),
			"agreement_reconciles":        stats.AgreementReconciles.Load(),
			"switch_accepted_packets":     stats.SwitchAcceptedPackets.Load(),
			"reconnects":                  stats.Reconnects.Load(),
			"event_queue_overflows":       stats.EventQueueOverflows.Load(),
			"wire_plaintext_canary_leaks": stats.WirePlaintextCanaryLeaks.Load(),
		})
	})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer ln.Close()
	apiSrv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = apiSrv.Serve(ln) }()
	defer apiSrv.Close()

	readyMsg, _ := json.Marshal(map[string]any{
		"status":    "ready",
		"api_url":   "http://" + ln.Addr().String(),
		"api_token": apiToken,
		"endpoints": len(slots),
	})
	fmt.Println(string(readyMsg))

	select {
	case <-ctx.Done():
	case <-gw.Bridge.Done():
		fmt.Fprintln(os.Stderr, "OTP switch exited")
	}
}
