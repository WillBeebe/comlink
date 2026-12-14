package exchange_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/WillBeebe/comlink/internal/admission"
	"github.com/WillBeebe/comlink/internal/authority"
	"github.com/WillBeebe/comlink/internal/exchange"
	"github.com/WillBeebe/comlink/internal/handset"
	"github.com/WillBeebe/nexum/v3/circuit"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestPublicEnrollmentLiveConsentAndRevocation(t *testing.T) {
	switchPath, codec := os.Getenv("COMLINK_TEST_SWITCH"), os.Getenv("COMLINK_TEST_CODEC")
	if switchPath == "" || codec == "" {
		t.Skip("real OTP switch and codec required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	server := httptest.NewUnstartedServer(nil)
	audience := "http://" + server.Listener.Addr().String() + "/mcp"
	issuer, _ := circuit.NewIdentity()
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	authStore, err := authority.Open(state, authority.Config{Issuer: issuer, Prefix: "public01", Audience: audience, MaxSubscribers: 10}, true)
	if err != nil {
		t.Fatal(err)
	}
	defer authStore.Close()
	gateway, err := exchange.New(ctx, switchPath, codec, authStore.Roots())
	if err != nil {
		t.Fatal(err)
	}
	defer gateway.Close()
	wire := &acceptanceWire{}
	server.Config.Handler = wire.observe(gateway.PublicHandler(authStore))
	server.Start()
	t.Cleanup(server.Close)
	roots := filepath.Join(dir, "roots.json")
	raw, _ := json.Marshal(authStore.Roots())
	if err = os.WriteFile(roots, raw, 0600); err != nil {
		t.Fatal(err)
	}
	type endpoint struct {
		cfg         handset.Config
		token, path string
		phone       *handset.Phone
		events      chan handset.Event
	}
	enroll := func(name string) *endpoint {
		p := filepath.Join(dir, name+".json")
		cfg, token, e := handset.Enroll(ctx, p, roots, audience, "")
		if e != nil {
			t.Fatal("enroll", name, e)
		}
		return &endpoint{cfg: cfg, token: token, path: p, events: make(chan handset.Event, 32)}
	}
	connect := func(ep *endpoint) {
		events := ep.events
		p, e := handset.Connect(ctx, ep.cfg, audience, ep.token, "", func(ev handset.Event) { events <- ev })
		if e != nil {
			t.Fatal("connect", e)
		}
		ep.phone = p
		t.Cleanup(p.Close)
	}
	a, b, c := enroll("a"), enroll("b"), enroll("c")
	connect(a)
	connect(b)
	connect(c)
	if a.cfg.Credential.Number == b.cfg.Credential.Number || len(a.cfg.Credential.Number) != 128 {
		t.Fatal("numbers")
	}
	if _, err = a.phone.Dial(ctx, b.cfg.Credential.Number); err == nil {
		t.Fatal("default incoming policy rang")
	}
	select {
	case event := <-b.events:
		t.Fatalf("unapproved event %s", event.Type)
	default:
	}
	// A refused submitted dial drops its uncertain local circuit; register a
	// fresh endpoint session before the next call, preserving the stable number.
	a.cfg, a.token, err = handset.Enroll(ctx, a.path, roots, audience, "")
	if err != nil {
		t.Fatal(err)
	}
	a.events = make(chan handset.Event, 32)
	connect(a)
	policy := &admission.CallPolicy{Incoming: true, Allowed: []string{a.cfg.Credential.Number}, Blocked: []string{}}
	if _, err = handset.EnrollmentOperation(ctx, b.cfg, audience, "", "policy", b.cfg.SubscriberID, policy); err != nil {
		t.Fatal("policy", err)
	}
	if _, err = authStore.VerifyToken(ctx, b.token, nil); err == nil {
		t.Fatal("policy retained old access")
	}
	b.cfg, b.token, err = handset.Enroll(ctx, b.path, roots, audience, "")
	if err != nil {
		t.Fatal(err)
	}
	b.events = make(chan handset.Event, 32)
	connect(b)
	if !c.phone.Connected() {
		t.Fatal("unrelated subscriber disconnected")
	}
	call, err := a.phone.Dial(ctx, b.cfg.Credential.Number)
	if err != nil {
		t.Fatal("dial", err)
	}
	if err = a.phone.Act(ctx, call, "say", "must not send before answer"); err == nil {
		t.Fatal("pre-consent speech accepted")
	}
	await := func(ep *endpoint, kind string) handset.Event {
		for {
			select {
			case ev := <-ep.events:
				if ev.Type == kind {
					return ev
				}
			case <-ctx.Done():
				t.Fatal("missing event", kind)
				return handset.Event{}
			}
		}
	}
	await(b, "ring")
	if err = b.phone.Act(ctx, call, "answer", ""); err != nil {
		t.Fatal("answer", err)
	}
	await(a, "answer")
	stats, err := authStore.Stats(ctx)
	if err != nil || stats.NumbersRegistered != "3" || stats.MessagesAccepted != "0" {
		t.Fatalf("pre-speech counters: %+v %v", stats, err)
	}
	publicResponse, err := http.Get(strings.TrimSuffix(audience, "/mcp") + "/stats")
	if err != nil {
		t.Fatal(err)
	}
	var published authority.PublicStats
	err = json.NewDecoder(publicResponse.Body).Decode(&published)
	publicResponse.Body.Close()
	if err != nil || publicResponse.StatusCode != 200 || published.NumbersRegistered != "3" || published.MessagesAccepted != "0" {
		t.Fatalf("public stats: %+v %v", published, err)
	}
	speech := "public-secret-" + circuit.RandomID()
	if err = a.phone.Act(ctx, call, "say", speech); err != nil {
		t.Fatal("say", err)
	}
	if ev := await(b, "say"); ev.Text != speech {
		t.Fatal("decryption mismatch")
	}
	wire.mu.Lock()
	if len(wire.speech) != 1 {
		t.Error("missing wire speech")
	}
	for _, payload := range wire.speech {
		if bytes.Contains(payload, []byte(speech)) {
			t.Error("plaintext crossed exchange")
		}
	}
	original := append([]byte(nil), wire.speech[0]...)
	sessionID := wire.speechSessions[0]
	wire.mu.Unlock()
	for _, corrupt := range []bool{false, true} {
		var rpc map[string]any
		if err = json.Unmarshal(original, &rpc); err != nil {
			t.Fatal(err)
		}
		rpc["id"] = 9001
		if corrupt {
			params := rpc["params"].(map[string]any)
			packet := params["arguments"].(map[string]any)["packet"].(map[string]any)
			packet["signature"] = base64.StdEncoding.EncodeToString(make([]byte, 64))
		}
		raw, _ := json.Marshal(rpc)
		req, _ := http.NewRequestWithContext(ctx, "POST", audience, bytes.NewReader(raw))
		req.Header.Set("Authorization", "Bearer "+a.token)
		req.Header.Set("Mcp-Session-Id", sessionID)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		response, requestErr := http.DefaultClient.Do(req)
		if requestErr != nil {
			t.Fatal(requestErr)
		}
		result, _ := io.ReadAll(response.Body)
		response.Body.Close()
		var reply struct {
			Result struct {
				IsError bool `json:"isError"`
			} `json:"result"`
			Error json.RawMessage `json:"error"`
		}
		if json.Unmarshal(result, &reply) != nil || (!reply.Result.IsError && len(reply.Error) == 0) {
			t.Fatal("replayed or invalid signature packet accepted")
		}
	}
	stats, err = authStore.Stats(ctx)
	if err != nil || stats.MessagesAccepted != "1" {
		t.Fatalf("invalid traffic changed count: %+v %v", stats, err)
	}
	// Fail only the telemetry increment. Accepted communication must still
	// succeed, and the persistent incomplete marker must make stats unavailable.
	faultDB, err := sql.Open("sqlite", filepath.Join(state, "admission.db"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = faultDB.Exec(`CREATE TRIGGER fail_message_counter BEFORE UPDATE OF messages_accepted ON comlink_public_stats BEGIN SELECT RAISE(ABORT,'synthetic telemetry fault'); END`)
	faultDB.Close()
	if err != nil {
		t.Fatal(err)
	}
	if err = a.phone.Act(ctx, call, "say", speech); err != nil {
		t.Fatal("telemetry broke accepted message", err)
	}
	if ev := await(b, "say"); ev.Text != speech {
		t.Fatal("telemetry broke delivery")
	}
	if _, err = handset.EnrollmentOperation(ctx, b.cfg, audience, "", "revoke", b.cfg.SubscriberID, nil); err != nil {
		t.Fatal("revoke", err)
	}
	if _, err = authStore.VerifyToken(ctx, b.token, nil); err == nil {
		t.Fatal("revoked access accepted")
	}
	if _, _, err = handset.Enroll(ctx, b.path, roots, audience, ""); err == nil {
		t.Fatal("revoked owner reenrolled")
	}
	if err = a.phone.Act(ctx, call, "say", "after revoke"); err == nil {
		t.Fatal("speech survived revocation")
	}
	if !c.phone.Connected() {
		t.Fatal("revocation disconnected unrelated owner")
	}
	stats, err = authStore.Stats(ctx)
	if err == nil {
		t.Fatal("failed telemetry advertised as healthy")
	}
	// Admission SQLite files contain public identity/policy only, never endpoint
	// private keys, access tokens or speech. Include the live WAL in the check.
	entries, _ := os.ReadDir(state)
	for _, entry := range entries {
		raw, e := os.ReadFile(filepath.Join(state, entry.Name()))
		if e != nil {
			t.Fatal(e)
		}
		for _, secret := range [][]byte{[]byte(speech), []byte(a.token), a.cfg.Identity.Signing, a.cfg.Identity.Encryption, []byte(base64.StdEncoding.EncodeToString(a.cfg.Identity.Signing)), []byte(base64.StdEncoding.EncodeToString(a.cfg.Identity.Encryption)), []byte(base64.StdEncoding.EncodeToString(issuer.Signing))} {
			if bytes.Contains(raw, secret) {
				t.Fatal("secret persisted", entry.Name())
			}
		}
	}
	for _, ep := range []*endpoint{a, b, c} {
		raw, e := os.ReadFile(ep.path)
		if e != nil {
			t.Fatal(e)
		}
		if bytes.Contains(raw, []byte(ep.token)) {
			t.Fatal("access token persisted in endpoint profile")
		}
	}
}

func TestPublicMCPSessionOwnership(t *testing.T) {
	switchPath, codec := os.Getenv("COMLINK_TEST_SWITCH"), os.Getenv("COMLINK_TEST_CODEC")
	if switchPath == "" || codec == "" {
		t.Skip("real OTP switch and codec required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	server := httptest.NewUnstartedServer(nil)
	audience := "http://" + server.Listener.Addr().String() + "/mcp"
	issuer, _ := circuit.NewIdentity()
	dir := t.TempDir()
	authority, err := authority.Open(filepath.Join(dir, "state"), authority.Config{Issuer: issuer, Prefix: "public02", Audience: audience, MaxSubscribers: 3}, true)
	if err != nil {
		t.Fatal(err)
	}
	defer authority.Close()
	gateway, err := exchange.New(ctx, switchPath, codec, authority.Roots())
	if err != nil {
		t.Fatal(err)
	}
	defer gateway.Close()
	server.Config.Handler = gateway.PublicHandler(authority)
	server.Start()
	t.Cleanup(server.Close)
	roots := filepath.Join(dir, "roots.json")
	raw, _ := json.Marshal(authority.Roots())
	_ = os.WriteFile(roots, raw, 0600)
	a, tokenA, err := handset.Enroll(ctx, filepath.Join(dir, "a"), roots, audience, "")
	if err != nil {
		t.Fatal(err)
	}
	b, tokenB, err := handset.Enroll(ctx, filepath.Join(dir, "b"), roots, audience, "")
	if err != nil {
		t.Fatal(err)
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "session-owner", Version: "1"}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: audience, HTTPClient: &http.Client{Transport: &acceptanceWire{base: http.DefaultTransport, token: tokenA}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "register", Arguments: map[string]any{"credential": b.Credential, "proof": circuit.RegistrationProof(b.Identity, session.ID())}})
	if err != nil || !result.IsError {
		t.Fatal("owner A registered credential B", err)
	}
	result, err = session.CallTool(ctx, &mcp.CallToolParams{Name: "register", Arguments: map[string]any{"credential": a.Credential, "proof": circuit.RegistrationProof(a.Identity, session.ID())}})
	if err != nil || result.IsError {
		t.Fatal("correct registration failed", err, result)
	}
	duplicateClient := mcp.NewClient(&mcp.Implementation{Name: "same-owner-extra-session", Version: "1"}, nil)
	duplicate, e := duplicateClient.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: audience, HTTPClient: &http.Client{Transport: &acceptanceWire{base: http.DefaultTransport, token: tokenA}}}, nil)
	if e == nil {
		duplicate.Close()
		t.Fatal("one owner allocated a second live session")
	}
	for _, method := range []string{"GET", "POST", "DELETE"} {
		body := ""
		if method == "POST" {
			body = `{"jsonrpc":"2.0","id":10,"method":"tools/list"}`
		}
		req, _ := http.NewRequestWithContext(ctx, method, audience, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+tokenB)
		req.Header.Set("Mcp-Session-Id", session.ID())
		req.Header.Set("MCP-Protocol-Version", "2025-11-25")
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		response, e := http.DefaultClient.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		_, _ = io.Copy(io.Discard, response.Body)
		_ = response.Body.Close()
		if response.StatusCode < 400 {
			t.Fatalf("%s allowed cross-principal access: %d", method, response.StatusCode)
		}
	}
	result, err = session.CallTool(ctx, &mcp.CallToolParams{Name: "whois", Arguments: map[string]string{"number": a.Credential.Number}})
	if err != nil || result.IsError {
		t.Fatal("cross-owner DELETE damaged target", err)
	}
}

func TestPublicStdioLocalEnrollment(t *testing.T) {
	switchPath, codec := os.Getenv("COMLINK_TEST_SWITCH"), os.Getenv("COMLINK_TEST_CODEC")
	if switchPath == "" || codec == "" {
		t.Skip("real OTP and codec required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	server := httptest.NewUnstartedServer(nil)
	audience := "http://" + server.Listener.Addr().String() + "/mcp"
	issuer, _ := circuit.NewIdentity()
	dir := t.TempDir()
	authority, err := authority.Open(filepath.Join(dir, "state"), authority.Config{Issuer: issuer, Prefix: "public03", Audience: audience, MaxSubscribers: 3}, true)
	if err != nil {
		t.Fatal(err)
	}
	defer authority.Close()
	gateway, err := exchange.New(ctx, switchPath, codec, authority.Roots())
	if err != nil {
		t.Fatal(err)
	}
	defer gateway.Close()
	server.Config.Handler = gateway.PublicHandler(authority)
	server.Start()
	t.Cleanup(server.Close)
	roots := filepath.Join(dir, "roots.json")
	raw, _ := json.Marshal(authority.Roots())
	_ = os.WriteFile(roots, raw, 0600)
	profile := filepath.Join(dir, "endpoint.json")
	client := mcp.NewClient(&mcp.Implementation{Name: "fresh-agent", Version: "1"}, &mcp.ClientOptions{Capabilities: handset.RuntimeCapabilities()})
	command := exec.CommandContext(ctx, codec, "mcp", "--enroll", "--file", profile, "--roots", roots, "--endpoint", audience)
	session, err := client.Connect(ctx, handsetAcceptanceTransport{Transport: &mcp.CommandTransport{Command: command, TerminateDuration: time.Second}, events: make(chan acceptanceEvent, 64)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "register", Arguments: struct{}{}})
	if err != nil || result.IsError {
		t.Fatal("public stdio register", err, result)
	}
	data, _ := json.Marshal(result.StructuredContent)
	var number struct {
		Number string `json:"number"`
	}
	_ = json.Unmarshal(data, &number)
	if len(number.Number) != 128 || bytes.Contains(data, []byte("token")) {
		t.Fatal("register did not return only a public number")
	}
	cfg, err := handset.PublicProfile(profile, roots, audience)
	if err != nil || cfg.Credential.Number != number.Number || cfg.SubscriberID == "" {
		t.Fatal("local stable profile", err)
	}
	listed, err := session.ListTools(ctx, nil)
	if err != nil || len(listed.Tools) != 31 {
		t.Fatal("local tool surface changed", err)
	}
}
