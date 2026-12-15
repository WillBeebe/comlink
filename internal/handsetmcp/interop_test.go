package handsetmcp_test

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/WillBeebe/comlink/admission"
	"github.com/WillBeebe/comlink/delivery"
	"github.com/WillBeebe/comlink/handset"
	"github.com/WillBeebe/comlink/internal/handsetmcp"
	"github.com/WillBeebe/comlink/internal/handsettest"
	"github.com/WillBeebe/comlink/internal/nexumtools"
	"github.com/WillBeebe/comlink/introduction"
	"github.com/WillBeebe/nexum/v3/circuit"
	"github.com/WillBeebe/nexum/v3/identity"
	"github.com/WillBeebe/nexum/v3/nex"
	"github.com/WillBeebe/nexum/v3/session"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const interopPrevTag = "v1.0.0"

func findGitRepoRoot(start string) string {
	dir, err := filepath.Abs(start)
	if err != nil {
		return ""
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return ""
		}
		dir = parent
	}
}

func isOfflineBuildFailure(out string) bool {
	lower := strings.ToLower(out)
	for _, needle := range []string{
		"module lookup disabled",
		"no such host",
		"temporary failure in name resolution",
		"network is unreachable",
		"connection refused",
		"i/o timeout",
		"dial tcp",
		"proxyconnect",
	} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

func resolvePrevComlinkBinary(t *testing.T) string {
	t.Helper()
	if prev := strings.TrimSpace(os.Getenv("COMLINK_INTEROP_PREV_BIN")); prev != "" {
		info, err := os.Stat(prev)
		if err != nil || info.IsDir() || info.Mode().Perm()&0111 == 0 {
			t.Fatalf("COMLINK_INTEROP_PREV_BIN=%q is not an executable file (err=%v)", prev, err)
		}
		return prev
	}
	enable := strings.TrimSpace(os.Getenv("COMLINK_INTEROP_ENABLE"))
	if enable == "0" {
		t.Skip("skipping cross-version interop: COMLINK_INTEROP_ENABLE=0")
	}
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("skipping cross-version interop: git unavailable and COMLINK_INTEROP_PREV_BIN unset")
	}
	repoRoot := findGitRepoRoot(".")
	if repoRoot == "" {
		t.Skip("skipping cross-version interop: not inside a git worktree and COMLINK_INTEROP_PREV_BIN unset")
	}
	if err := exec.Command("git", "-C", repoRoot, "rev-parse", "--verify", "-q", "refs/tags/"+interopPrevTag).Run(); err != nil {
		t.Skipf("skipping cross-version interop: neither COMLINK_INTEROP_PREV_BIN nor git tag %s is available", interopPrevTag)
	}

	buildDir := t.TempDir()
	srcDir := filepath.Join(buildDir, "src")
	if err := os.MkdirAll(srcDir, 0700); err != nil {
		t.Fatal(err)
	}
	archOut, err := exec.Command("git", "-C", repoRoot, "archive", "--format=tar", interopPrevTag).Output()
	if err != nil {
		t.Skipf("skipping cross-version interop: git archive %s failed: %v", interopPrevTag, err)
	}
	tr := tar.NewReader(bytes.NewReader(archOut))
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("read git archive %s: %v", interopPrevTag, err)
		}
		clean := filepath.Clean(hdr.Name)
		if strings.HasPrefix(clean, "..") || filepath.IsAbs(clean) {
			continue
		}
		dst := filepath.Join(srcDir, clean)
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(dst, 0755); err != nil {
				t.Fatal(err)
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(dst), 0755); err != nil {
				t.Fatal(err)
			}
			f, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, os.FileMode(hdr.Mode)&0777)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := io.Copy(f, tr); err != nil {
				_ = f.Close()
				t.Fatal(err)
			}
			if err := f.Close(); err != nil {
				t.Fatal(err)
			}
		}
	}

	binPath := filepath.Join(buildDir, "comlink-"+interopPrevTag)
	runBuild := func(offline bool) ([]byte, error) {
		bctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		cmd := exec.CommandContext(bctx, "go", "build", "-mod=readonly", "-o", binPath, "./cmd/comlink")
		cmd.Dir = srcDir
		env := append([]string{}, os.Environ()...)
		env = append(env, "GOWORK=off")
		if offline {
			env = append(env, "GOPROXY=off")
		}
		cmd.Env = env
		return cmd.CombinedOutput()
	}

	out, err := runBuild(true)
	if err == nil {
		return binPath
	}
	if enable == "1" && strings.TrimSpace(os.Getenv("GOPROXY")) != "off" {
		out, err = runBuild(false)
		if err == nil {
			return binPath
		}
		if isOfflineBuildFailure(string(out)) {
			t.Skipf("skipping cross-version interop: unable to fetch %s dependencies offline: %v", interopPrevTag, err)
		}
		t.Fatalf("build %s failed: %v\n%s", interopPrevTag, err, out)
	}
	if isOfflineBuildFailure(string(out)) {
		t.Skipf("skipping cross-version interop: %s dependencies not cached offline; set COMLINK_INTEROP_PREV_BIN or COMLINK_INTEROP_ENABLE=1", interopPrevTag)
	}
	t.Fatalf("offline build %s failed: %v\n%s", interopPrevTag, err, out)
	return ""
}

type interopServer struct {
	server          *httptest.Server
	roots           map[string]string
	agreePackets    atomic.Int64
	challengePrefix atomic.Value
}

func newInteropServer(t *testing.T, mother circuit.Identity) *interopServer {
	t.Helper()
	mpub, err := mother.Public()
	if err != nil {
		t.Fatal(err)
	}
	roots := map[string]string{"mother00": base64.StdEncoding.EncodeToString(mpub.Signing)}
	is := &interopServer{roots: roots}
	is.challengePrefix.Store(admission.DomainPrefix)

	var mu sync.Mutex
	challenges := map[string]admission.Challenge{}
	credentials := map[string]circuit.Credential{}
	policies := map[string]admission.CallPolicy{}

	enrollSrv := mcp.NewServer(&mcp.Implementation{Name: "interop-enroll", Version: "1"}, &mcp.ServerOptions{
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	anySchema := json.RawMessage(`{"type":"object","additionalProperties":true}`)
	mcp.AddTool(enrollSrv, &mcp.Tool{Name: "identity.challenge", Description: "challenge", InputSchema: anySchema}, func(_ context.Context, _ *mcp.CallToolRequest, req admission.ChallengeRequest) (*mcp.CallToolResult, any, error) {
		now := time.Now().UTC()
		if !req.Valid(req.Audience, now) {
			return nil, nil, admission.ErrDenied
		}
		mu.Lock()
		defer mu.Unlock()
		subID := req.SubscriberID
		if subID == "" {
			sum := sha256.Sum256(req.Owner.Signing)
			subID = hex.EncodeToString(sum[:])
		}
		cred, ok := credentials[subID]
		if !ok {
			num := "mother00" + strings.Repeat(subID, 2)[:120]
			var err error
			cred, err = circuit.Mint(mother, num, req.Owner)
			if err != nil {
				return nil, nil, err
			}
			credentials[subID] = cred
			policies[subID] = admission.CallPolicy{Incoming: true, AllowUnknown: true, Allowed: []string{}, Blocked: []string{}}
		}
		cidRaw := make([]byte, 32)
		_, _ = rand.Read(cidRaw)
		ch := admission.Challenge{
			Version:      1,
			Generation:   1,
			ID:           hex.EncodeToString(cidRaw),
			Purpose:      req.Purpose,
			Audience:     req.Audience,
			Owner:        req.Owner,
			SubscriberID: subID,
			Credential:   cred,
			Policy:       req.Policy,
			Issuer:       mpub,
			At:           now,
			ExpiresAt:    now.Add(admission.ChallengeTTL),
		}
		if req.Purpose == "enroll" || req.Purpose == "access" || req.Purpose == "refresh" {
			ep, err := identity.FromComlink(cred, roots)
			if err != nil {
				return nil, nil, err
			}
			ref := identity.Reference{Namespace: admission.SubjectNamespace, Authority: mpub.ID(), ID: subID}
			draft, err := identity.Draft(mpub, ref, req.Audience, []identity.Endpoint{ep}, now, admission.BindingTTL)
			if err != nil {
				return nil, nil, err
			}
			signed, err := draft.Countersign(mother)
			if err != nil {
				return nil, nil, err
			}
			ch.Binding = &signed
		}
		unsigned := ch.Unsigned()
		raw, _ := json.Marshal(unsigned)
		prefix := is.challengePrefix.Load().(string)
		ch.Signature = ed25519.Sign(mother.Signing, append([]byte(prefix+"challenge\x00"), raw...))
		challenges[ch.ID] = ch
		return nil, ch, nil
	})
	mcp.AddTool(enrollSrv, &mcp.Tool{Name: "identity.complete", Description: "complete", InputSchema: anySchema}, func(_ context.Context, _ *mcp.CallToolRequest, comp admission.Completion) (*mcp.CallToolResult, any, error) {
		mu.Lock()
		ch, ok := challenges[comp.ChallengeID]
		if ok {
			delete(challenges, comp.ChallengeID)
		}
		pol := policies[ch.SubscriberID]
		mu.Unlock()
		if !ok {
			return nil, nil, admission.ErrDenied
		}
		if !ed25519.Verify(ch.Owner.Signing, admission.Wire("owner-proof", ch), comp.OwnerSignature) {
			return nil, nil, admission.ErrDenied
		}
		signed, err := ch.Binding.WithSignature(ch.Owner.ID(), comp.BindingSignature)
		if err != nil {
			return nil, nil, err
		}
		active, err := signed.VerifiedActive()
		if err != nil {
			return nil, nil, err
		}
		tokRaw := make([]byte, 32)
		_, _ = rand.Read(tokRaw)
		return nil, admission.Enrollment{
			SubscriberID: ch.SubscriberID,
			Credential:   ch.Credential,
			Binding:      active,
			Policy:       pol,
			AccessToken:  hex.EncodeToString(tokRaw),
			ExpiresAt:    time.Now().UTC().Add(admission.AccessTTL),
		}, nil
	})

	enrollHandler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return enrollSrv }, &mcp.StreamableHTTPOptions{JSONResponse: true})
	ex := handsettest.NewMockExchange(roots)
	mcpBase := ex.Handler()
	mcpHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			body, err := io.ReadAll(r.Body)
			if err == nil {
				r.Body = io.NopCloser(bytes.NewReader(body))
				var rpc struct {
					Method string `json:"method"`
					Params struct {
						Name string `json:"name"`
					} `json:"params"`
				}
				if json.Unmarshal(body, &rpc) == nil && rpc.Method == "tools/call" && rpc.Params.Name == "agree" {
					is.agreePackets.Add(1)
				}
			}
		}
		mcpBase.ServeHTTP(w, r)
	})

	mux := http.NewServeMux()
	mux.Handle("/enroll/mcp", enrollHandler)
	mux.Handle("/mcp", mcpHandler)
	is.server = httptest.NewServer(mux)
	t.Cleanup(func() {
		is.server.CloseClientConnections()
		is.server.Close()
	})
	return is
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type interopEndpoint struct {
	client *mcp.ClientSession
	events chan handset.LiveEvent
	stderr *syncBuffer
}

func (e interopEndpoint) call(t *testing.T, ctx context.Context, name string, args any, wantErr bool) json.RawMessage {
	t.Helper()
	res, err := e.client.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("%s rpc err: %v (stderr=%q)", name, err, e.stderrString())
	}
	if res.IsError != wantErr {
		raw, _ := json.Marshal(res.Content)
		t.Fatalf("%s isError=%v want=%v content=%s (stderr=%q)", name, res.IsError, wantErr, raw, e.stderrString())
	}
	raw, _ := json.Marshal(res.StructuredContent)
	return raw
}

func (e interopEndpoint) waitEvent(t *testing.T, kind string) handset.LiveEvent {
	t.Helper()
	timer := time.NewTimer(10 * time.Second)
	defer timer.Stop()
	for {
		select {
		case ev := <-e.events:
			if ev.Type == kind {
				return ev
			}
		case <-timer.C:
			t.Fatalf("timed out waiting for event %q (stderr=%q)", kind, e.stderrString())
			return handset.LiveEvent{}
		}
	}
}

func (e interopEndpoint) stderrString() string {
	if e.stderr == nil {
		return ""
	}
	return e.stderr.String()
}

func startPrevMCP(t *testing.T, ctx context.Context, bin, stateDir, profile, rootsFile, endpoint string) interopEndpoint {
	t.Helper()
	if err := os.MkdirAll(stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	// Flags match v1.0.0 cmd/comlink/main.go: mcp --enroll --state --file --roots --endpoint.
	cmd := exec.CommandContext(ctx, bin, "mcp", "--enroll", "--state", stateDir, "--file", profile, "--roots", rootsFile, "--endpoint", endpoint)
	stderr := &syncBuffer{}
	cmd.Stderr = stderr
	events := make(chan handset.LiveEvent, 128)
	client := mcp.NewClient(&mcp.Implementation{Name: "interop-prev-client", Version: "1"}, &mcp.ClientOptions{
		Capabilities: handset.RuntimeCapabilities(),
	})
	cs, err := client.Connect(ctx, handsetmcp.NewLiveTestTransportForTest(&mcp.CommandTransport{Command: cmd}, events), nil)
	if err != nil {
		t.Fatalf("connect %s mcp: %v (stderr=%q)", bin, err, stderr.String())
	}
	t.Cleanup(func() { _ = cs.Close() })
	return interopEndpoint{client: cs, events: events, stderr: stderr}
}

func TestCrossVersionInterop(t *testing.T) {
	prevBin := resolvePrevComlinkBinary(t)

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	// Verify the previous binary responds to `version`.
	if verOut, err := exec.CommandContext(ctx, prevBin, "version").CombinedOutput(); err != nil {
		t.Fatalf("%s version failed: %v (%s)", prevBin, err, verOut)
	}

	mother, err := circuit.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	srv := newInteropServer(t, mother)
	endpoint := srv.server.URL + "/mcp"

	dir := t.TempDir()
	rootsFile := filepath.Join(dir, "roots.json")
	rootsRaw, _ := json.Marshal(srv.roots)
	if err := os.WriteFile(rootsFile, rootsRaw, 0600); err != nil {
		t.Fatal(err)
	}

	t.Run("DialSayAgreementAndChunked", func(t *testing.T) {
		headID, headPub := handsettest.DeterministicCircuitIdentity(t, "comlink/interop/head")
		prevID, prevPub := handsettest.DeterministicCircuitIdentity(t, "comlink/interop/prev")

		headDir := filepath.Join(dir, "head")
		prevDir := filepath.Join(dir, "prev")
		if err := os.MkdirAll(headDir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(prevDir, 0700); err != nil {
			t.Fatal(err)
		}
		headProfile := filepath.Join(headDir, "profile.json")
		prevProfile := filepath.Join(prevDir, "profile.json")
		writeSeedProfile := func(path string, id circuit.Identity) {
			raw, _ := json.Marshal(handset.Config{Identity: id, Roots: srv.roots, Audience: endpoint})
			if err := os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
		}
		writeSeedProfile(headProfile, headID)
		writeSeedProfile(prevProfile, prevID)

		// Enroll HEAD through /enroll/mcp and serve over in-memory transport.
		headCfg, headTok, err := handset.Enroll(ctx, headProfile, rootsFile, endpoint, "")
		if err != nil {
			t.Fatalf("HEAD Enroll: %v", err)
		}
		ct, st := mcp.NewInMemoryTransports()
		headCtx, headCancel := context.WithCancel(ctx)
		defer headCancel()
		headDone := make(chan struct{})
		go func() {
			defer close(headDone)
			_ = handsetmcp.ServeTransportWithOptions(headCtx, headCfg, endpoint, headTok, "", st, handsetmcp.ServeOptions{Packs: []handsetmcp.ToolPack{nexumtools.New(nil)}}, headProfile)
		}()
		headEvents := make(chan handset.LiveEvent, 128)
		headClient := mcp.NewClient(&mcp.Implementation{Name: "interop-head-client", Version: "1"}, &mcp.ClientOptions{
			Capabilities: handset.RuntimeCapabilities(),
		})
		headCS, err := headClient.Connect(ctx, handsetmcp.NewLiveTestTransportForTest(ct, headEvents), nil)
		if err != nil {
			t.Fatalf("HEAD connect: %v", err)
		}
		defer func() { _ = headCS.Close() }()
		head := interopEndpoint{client: headCS, events: headEvents}

		prev := startPrevMCP(t, ctx, prevBin, prevDir, prevProfile, rootsFile, endpoint)

		// Register both endpoints with introductions to exercise comlink/admission/v1/ and comlink/introduction/v1.
		var headReg, prevReg struct {
			Number string `json:"number"`
		}
		if err := json.Unmarshal(head.call(t, ctx, "register", map[string]any{"name": "head-ep", "bio": "current"}, false), &headReg); err != nil || len(headReg.Number) != 128 {
			t.Fatalf("head register: %+v err=%v", headReg, err)
		}
		if err := json.Unmarshal(prev.call(t, ctx, "register", map[string]any{"name": "prev-ep", "bio": "v1.0.0"}, false), &prevReg); err != nil || len(prevReg.Number) != 128 {
			t.Fatalf("prev register: %+v err=%v", prevReg, err)
		}

		// Cross-version whois verifies signed introduction profile.
		var whoisOut struct {
			Online       bool                 `json:"online"`
			Introduction introduction.Profile `json:"introduction"`
		}
		if err := json.Unmarshal(head.call(t, ctx, "whois", map[string]any{"number": prevReg.Number}, false), &whoisOut); err != nil || !whoisOut.Online || whoisOut.Introduction.Name != "prev-ep" {
			t.Fatalf("head whois prev: %+v err=%v", whoisOut, err)
		}
		if err := json.Unmarshal(prev.call(t, ctx, "whois", map[string]any{"number": headReg.Number}, false), &whoisOut); err != nil || !whoisOut.Online || whoisOut.Introduction.Name != "head-ep" {
			t.Fatalf("prev whois head: %+v err=%v", whoisOut, err)
		}

		// Dial HEAD -> prev, answer prev -> HEAD, say both ways.
		var dialEnv delivery.Envelope
		if err := json.Unmarshal(head.call(t, ctx, "dial", map[string]any{"to": prevReg.Number}, false), &dialEnv); err != nil || dialEnv.Outcome != delivery.SwitchAccepted {
			t.Fatalf("dial: %+v err=%v", dialEnv, err)
		}
		ring := prev.waitEvent(t, "ring")
		if ring.Call != dialEnv.Call || ring.From != headReg.Number {
			t.Fatalf("unexpected ring: %+v", ring)
		}
		prev.call(t, ctx, "answer", map[string]any{"call": dialEnv.Call}, false)
		head.waitEvent(t, "answer")

		head.call(t, ctx, "say", map[string]any{"call": dialEnv.Call, "text": "hello from head"}, false)
		if ev := prev.waitEvent(t, "say"); ev.Text != "hello from head" {
			t.Fatalf("prev say = %q, want %q", ev.Text, "hello from head")
		}
		prev.call(t, ctx, "say", map[string]any{"call": dialEnv.Call, "text": "hello from prev"}, false)
		if ev := head.waitEvent(t, "say"); ev.Text != "hello from prev" {
			t.Fatalf("head say = %q, want %q", ev.Text, "hello from prev")
		}

		// Agreement open, apply (admit both + commit), and ack across HEAD <-> prev.
		var agOpen struct {
			Agreement struct {
				AgreementID string `json:"AgreementID"`
			} `json:"agreement"`
			Delivery *delivery.Envelope `json:"delivery"`
		}
		if err := json.Unmarshal(head.call(t, ctx, "agreement_open", map[string]any{
			"call": dialEnv.Call, "purpose": "interop check", "outcome": "converged", "scope": "interop/v1", "nonce": "interop-1",
		}, false), &agOpen); err != nil || agOpen.Agreement.AgreementID == "" || agOpen.Delivery.Outcome != delivery.SwitchAccepted {
			t.Fatalf("agreement_open: %+v err=%v", agOpen, err)
		}
		if ev := prev.waitEvent(t, "agreement"); ev.Text != "" {
			t.Fatalf("prev agreement open leaked text: %q", ev.Text)
		}
		pid := agOpen.Agreement.AgreementID

		head.call(t, ctx, "agreement_apply", map[string]any{"call": dialEnv.Call, "protocol_id": pid, "request": "head-admit", "action": "admit"}, false)
		prev.waitEvent(t, "agreement")
		prev.call(t, ctx, "agreement_apply", map[string]any{"call": dialEnv.Call, "protocol_id": pid, "request": "prev-admit", "action": "admit"}, false)
		head.waitEvent(t, "agreement")
		head.call(t, ctx, "agreement_apply", map[string]any{"call": dialEnv.Call, "protocol_id": pid, "request": "head-commit", "action": "commit"}, false)
		prev.waitEvent(t, "agreement")
		prev.call(t, ctx, "agreement_apply", map[string]any{"call": dialEnv.Call, "protocol_id": pid, "request": "prev-ack", "action": "ack"}, false)
		head.waitEvent(t, "agreement")

		type agViewResp struct {
			View struct {
				Phase string `json:"phase"`
				Head  string `json:"head"`
			} `json:"view"`
			PeerConvergence map[string]session.PeerSyncSummary `json:"peer_convergence"`
		}
		var hv, pv agViewResp
		if err := json.Unmarshal(head.call(t, ctx, "agreement_view", map[string]any{"protocol_id": pid}, false), &hv); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(prev.call(t, ctx, "agreement_view", map[string]any{"protocol_id": pid}, false), &pv); err != nil {
			t.Fatal(err)
		}
		if hv.View.Phase != "working" || pv.View.Phase != "working" || hv.View.Head != pv.View.Head {
			t.Fatalf("agreement views diverged: head=%+v prev=%+v", hv.View, pv.View)
		}
		if conv := hv.PeerConvergence[prevPub.ID()]; !conv.Converged || conv.PendingSteps != 0 {
			t.Fatalf("head did not record prev ack convergence: %+v", conv)
		}

		// >60 KiB chunked envelope in both directions via streaming_report_verify.
		makeBigReport := func(taskID string, signer circuit.Identity, pub circuit.Public, fill byte) (nex.StreamingWorkReport, string) {
			rep, err := nex.NewStreamingWorkReport(taskID, 1, pub.ID())
			if err != nil {
				t.Fatal(err)
			}
			payload := bytes.Repeat([]byte{fill}, 66*1024)
			if _, err := rep.AppendCheckpoint(signer, payload, "chunked interop", time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)); err != nil {
				t.Fatal(err)
			}
			root, err := rep.SealSigned(signer, "done")
			if err != nil {
				t.Fatal(err)
			}
			return *rep, root
		}

		headRep, headRoot := makeBigReport("interop-chunk-head-to-prev", headID, headPub, 0x5a)
		beforeAgree := srv.agreePackets.Load()
		head.call(t, ctx, "streaming_report_verify", map[string]any{
			"call": dialEnv.Call, "worker_pub": headPub, "report": headRep,
		}, false)
		if ev := prev.waitEvent(t, "agreement"); ev.Text != "" {
			t.Fatalf("prev chunked agreement leaked text: %q", ev.Text)
		}
		if delta := srv.agreePackets.Load() - beforeAgree; delta < 2 {
			t.Fatalf("HEAD->prev >60 KiB envelope sent %d agree packet(s), want >= 2", delta)
		}

		prevRep, prevRoot := makeBigReport("interop-chunk-prev-to-head", prevID, prevPub, 0xa5)
		beforeAgree = srv.agreePackets.Load()
		prev.call(t, ctx, "streaming_report_verify", map[string]any{
			"call": dialEnv.Call, "worker_pub": prevPub, "report": prevRep,
		}, false)
		if ev := head.waitEvent(t, "agreement"); ev.Text != "" {
			t.Fatalf("head chunked agreement leaked text: %q", ev.Text)
		}
		if delta := srv.agreePackets.Load() - beforeAgree; delta < 2 {
			t.Fatalf("prev->HEAD >60 KiB envelope sent %d agree packet(s), want >= 2", delta)
		}

		// Hangup and also confirm reverse dial -> reject.
		prev.call(t, ctx, "hangup", map[string]any{"call": dialEnv.Call}, false)
		head.waitEvent(t, "hangup")

		var revDial delivery.Envelope
		if err := json.Unmarshal(prev.call(t, ctx, "dial", map[string]any{"to": headReg.Number}, false), &revDial); err != nil || revDial.Outcome != delivery.SwitchAccepted {
			t.Fatalf("reverse dial: %+v err=%v", revDial, err)
		}
		head.waitEvent(t, "ring")
		head.call(t, ctx, "reject", map[string]any{"call": revDial.Call}, false)
		prev.waitEvent(t, "reject")

		// Close both sessions and verify both on-disk stores durably persisted the chunked reports.
		_ = prev.client.Close()
		_ = headCS.Close()
		headCancel()
		<-headDone

		prevSess, err := session.Open(prevProfile, prevID, prevReg.Number)
		if err != nil {
			t.Fatalf("open prev agreement store: %v", err)
		}
		gotOnPrev, err := prevSess.GetStreamingReport("interop-chunk-head-to-prev")
		if err != nil || gotOnPrev.SealedRootDigest != headRoot {
			t.Fatalf("prev stored chunked report mismatch: root=%q want=%q err=%v", gotOnPrev.SealedRootDigest, headRoot, err)
		}
		headSess, err := session.Open(headProfile, headID, headReg.Number)
		if err != nil {
			t.Fatalf("open head agreement store: %v", err)
		}
		gotOnHead, err := headSess.GetStreamingReport("interop-chunk-prev-to-head")
		if err != nil || gotOnHead.SealedRootDigest != prevRoot {
			t.Fatalf("head stored chunked report mismatch: root=%q want=%q err=%v", gotOnHead.SealedRootDigest, prevRoot, err)
		}
	})

	t.Run("MismatchedPrefixFailsAdmission", func(t *testing.T) {
		const legacyPrefix = "github.com/WillBeebe/comlink/admission/v1/"
		srv.challengePrefix.Store(legacyPrefix)
		t.Cleanup(func() { srv.challengePrefix.Store(admission.DomainPrefix) })

		// 1. Previous binary (v1.0.0) refuses challenge signed with legacy prefix.
		badPrevDir := filepath.Join(dir, "bad-prev")
		badPrevProfile := filepath.Join(badPrevDir, "profile.json")
		badPrev := startPrevMCP(t, ctx, prevBin, badPrevDir, badPrevProfile, rootsFile, endpoint)
		badPrev.call(t, ctx, "register", map[string]any{}, true)
		_ = badPrev.client.Close()

		// 2. HEAD refuses challenge signed with legacy prefix.
		badHeadDir := filepath.Join(dir, "bad-head")
		if err := os.MkdirAll(badHeadDir, 0700); err != nil {
			t.Fatal(err)
		}
		if _, _, err := handset.Enroll(ctx, filepath.Join(badHeadDir, "profile.json"), rootsFile, endpoint, ""); err == nil {
			t.Fatal("HEAD Enroll unexpectedly accepted challenge signed with legacy prefix")
		}

		// 3. Server-side ChallengeRequest verification refuses request signed with legacy prefix.
		clientID, _ := handsettest.DeterministicCircuitIdentity(t, "comlink/interop/legacy-req")
		req, err := admission.Request(clientID, "enroll", "", endpoint, nil, time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		if !req.Valid(endpoint, time.Now().UTC()) {
			t.Fatal("canonical ChallengeRequest unexpectedly failed Valid")
		}
		unsigned := req
		unsigned.Signature = nil
		raw, _ := json.Marshal(unsigned)
		req.Signature = ed25519.Sign(clientID.Signing, append([]byte(legacyPrefix+"request\x00"), raw...))
		if req.Valid(endpoint, time.Now().UTC()) {
			t.Fatal("legacy-prefixed ChallengeRequest unexpectedly passed Valid")
		}
	})
}
