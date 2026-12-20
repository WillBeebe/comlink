package nexumtools

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/WillBeebe/comlink/delivery"
	"github.com/WillBeebe/comlink/handset"
	"github.com/WillBeebe/comlink/internal/handsetmcp"
	"github.com/WillBeebe/comlink/internal/mcpdelivery"
	"github.com/WillBeebe/nexum/v3/adapter"
	"github.com/WillBeebe/nexum/v3/circuit"
	"github.com/WillBeebe/nexum/v3/nex"
	"github.com/WillBeebe/nexum/v3/session"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestAgreementErrorResultPreservesDiagnostic(t *testing.T) {
	res, payload, err := agreementErrorResult(agreementToolResult{}, errors.New("nex: protocol not found"))
	if err != nil {
		t.Fatalf("unexpected rpc error: %v", err)
	}
	if res == nil || !res.IsError {
		t.Fatalf("expected IsError=true, got %+v", res)
	}
	out, ok := payload.(agreementToolResult)
	if !ok {
		t.Fatalf("expected agreementToolResult payload, got %T", payload)
	}
	if out.Agreement.Error != "nex: protocol not found" {
		t.Fatalf("expected diagnostic error text preserved, got %q", out.Agreement.Error)
	}

	// Existing structured Agreement.Error must not be overwritten.
	existing := agreementToolResult{Agreement: adapter.AuthenticatedResponse{Error: "existing protocol refusal"}}
	_, payload2, _ := agreementErrorResult(existing, errors.New("secondary error"))
	out2 := payload2.(agreementToolResult)
	if out2.Agreement.Error != "existing protocol refusal" {
		t.Fatalf("existing error overwritten: got %q", out2.Agreement.Error)
	}
}

type v3TestTransport struct {
	mcp.Transport
	events chan handset.LiveEvent
}

func (t v3TestTransport) Connect(ctx context.Context) (mcp.Connection, error) {
	c, err := t.Transport.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return &v3TestConn{Connection: c, events: t.events}, nil
}

type v3TestConn struct {
	mcp.Connection
	events chan handset.LiveEvent
	seq    uint64
}

func (c *v3TestConn) Read(ctx context.Context) (jsonrpc.Message, error) {
	for {
		msg, err := c.Connection.Read(ctx)
		if err != nil {
			return nil, err
		}
		r, ok := msg.(*jsonrpc.Request)
		if !ok || r.Method != handset.EventNotification {
			return msg, nil
		}
		var event handset.LiveEvent
		if r.ID.IsValid() || json.Unmarshal(r.Params, &event) != nil || event.Version != handset.EventVersion || event.Seq != c.seq+1 {
			return nil, errors.New("invalid or unordered live event")
		}
		c.seq = event.Seq
		select {
		case c.events <- event:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

type v3TestExchange struct {
	mu          sync.Mutex
	roots       map[string]string
	sessions    map[string]*mcp.ServerSession
	credentials map[string]circuit.Credential
	calls       map[string]circuit.State
}

func newV3TestExchange(roots map[string]string) *v3TestExchange {
	return &v3TestExchange{
		roots:       roots,
		sessions:    make(map[string]*mcp.ServerSession),
		credentials: make(map[string]circuit.Credential),
		calls:       make(map[string]circuit.State),
	}
}

func (m *v3TestExchange) handler() http.Handler {
	srv := mcp.NewServer(&mcp.Implementation{Name: "v3-mock-exchange", Version: "1"}, &mcp.ServerOptions{
		Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		Capabilities: &mcp.ServerCapabilities{Logging: &mcp.LoggingCapabilities{}},
	})
	anyObjSchema := json.RawMessage(`{"type":"object","additionalProperties":true}`)
	mcp.AddTool(srv, &mcp.Tool{Name: "register", Description: "register", InputSchema: anyObjSchema}, func(_ context.Context, r *mcp.CallToolRequest, rawArgs json.RawMessage) (*mcp.CallToolResult, any, error) {
		var in struct {
			Credential circuit.Credential `json:"credential"`
			Proof      []byte             `json:"proof"`
			MaxCalls   int                `json:"max_calls,omitempty"`
		}
		if err := json.Unmarshal(rawArgs, &in); err != nil {
			return nil, nil, err
		}
		if in.Credential.Admitted(m.roots) != nil || circuit.VerifyRegistration(in.Credential, r.Session.ID(), in.Proof) != nil {
			return nil, nil, errors.New("bad registration")
		}
		m.mu.Lock()
		m.sessions[in.Credential.Number] = r.Session
		m.credentials[in.Credential.Number] = in.Credential
		m.mu.Unlock()
		return nil, map[string]any{"ok": true, "max_calls": max(1, in.MaxCalls)}, nil
	})
	mcp.AddTool(srv, &mcp.Tool{Name: "whois", Description: "whois", InputSchema: anyObjSchema}, func(_ context.Context, _ *mcp.CallToolRequest, in struct {
		Number string `json:"number"`
	}) (*mcp.CallToolResult, any, error) {
		m.mu.Lock()
		defer m.mu.Unlock()
		cred, ok := m.credentials[in.Number]
		if !ok {
			return nil, map[string]any{"online": false}, nil
		}
		return nil, map[string]any{"online": true, "credential": cred}, nil
	})
	mcp.AddTool(srv, &mcp.Tool{Name: "dial", Description: "dial", InputSchema: anyObjSchema}, func(ctx context.Context, _ *mcp.CallToolRequest, rawArgs json.RawMessage) (*mcp.CallToolResult, any, error) {
		var in struct {
			Packet circuit.Packet `json:"packet"`
		}
		if err := json.Unmarshal(rawArgs, &in); err != nil {
			return nil, nil, err
		}
		m.mu.Lock()
		caller, ok1 := m.credentials[in.Packet.From]
		callee, ok2 := m.credentials[in.Packet.To]
		target := m.sessions[in.Packet.To]
		m.mu.Unlock()
		if !ok1 || !ok2 || target == nil {
			return mcpdelivery.Result(delivery.Local(delivery.Refused, in.Packet.Call, in.Packet.Seq, errors.New("offline")))
		}
		st, err := circuit.Open(caller, callee, in.Packet)
		if err != nil {
			return mcpdelivery.Result(delivery.Local(delivery.Refused, in.Packet.Call, in.Packet.Seq, err))
		}
		m.mu.Lock()
		m.calls[in.Packet.Call] = st
		m.mu.Unlock()
		_ = target.Log(ctx, &mcp.LoggingMessageParams{
			Level:  "info",
			Logger: "comlink.events",
			Data:   handset.Event{Type: "ring", Call: in.Packet.Call, Packet: in.Packet, State: &st},
		})
		return mcpdelivery.Result(delivery.Accepted(in.Packet.Call, in.Packet.Seq))
	})
	for _, action := range []string{"answer", "reject", "hangup", "say", "agree"} {
		act := action
		mcp.AddTool(srv, &mcp.Tool{Name: act, Description: act, InputSchema: anyObjSchema}, func(ctx context.Context, _ *mcp.CallToolRequest, rawArgs json.RawMessage) (*mcp.CallToolResult, any, error) {
			var in struct {
				Packet circuit.Packet `json:"packet"`
			}
			if err := json.Unmarshal(rawArgs, &in); err != nil {
				return nil, nil, err
			}
			m.mu.Lock()
			st, ok := m.calls[in.Packet.Call]
			if !ok {
				m.mu.Unlock()
				return mcpdelivery.Result(delivery.Local(delivery.CallClosed, in.Packet.Call, in.Packet.Seq, errors.New("call closed")))
			}
			next, err := circuit.Apply(st, in.Packet)
			if err != nil {
				m.mu.Unlock()
				return mcpdelivery.Result(delivery.Local(delivery.Refused, in.Packet.Call, in.Packet.Seq, err))
			}
			if act == "reject" || act == "hangup" {
				delete(m.calls, in.Packet.Call)
			} else {
				m.calls[in.Packet.Call] = next
			}
			target := m.sessions[in.Packet.To]
			m.mu.Unlock()
			if target != nil {
				_ = target.Log(ctx, &mcp.LoggingMessageParams{
					Level:  "info",
					Logger: "comlink.events",
					Data:   handset.Event{Type: act, Call: in.Packet.Call, Packet: in.Packet},
				})
			}
			return mcpdelivery.Result(delivery.Accepted(in.Packet.Call, in.Packet.Seq))
		})
	}
	return mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, &mcp.StreamableHTTPOptions{JSONResponse: true})
}

func TestV3MCPToolsOfflineAndEndToEndCircuit(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	mother, err := circuit.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	mpub, _ := mother.Public()
	roots := map[string]string{"mother00": base64.StdEncoding.EncodeToString(mpub.Signing)}
	exch := newV3TestExchange(roots)
	srv := httptest.NewServer(exch.handler())
	t.Cleanup(srv.Close)

	dir := t.TempDir()
	type ep struct {
		id     nex.Identity
		pub    nex.Public
		num    string
		client *mcp.ClientSession
		events chan handset.LiveEvent
	}
	startEP := func(suffix string) ep {
		id, _ := circuit.NewIdentity()
		pub, _ := id.Public()
		num := "mother00" + strings.Repeat(suffix, 120)
		cred, _ := circuit.Mint(mother, num, pub)
		cfg := handset.Config{Identity: id, Credential: cred, Roots: roots}
		profPath := filepath.Join(dir, suffix+".json")
		ct, st := mcp.NewInMemoryTransports()
		go func() {
			_ = handsetmcp.ServeTransportWithOptions(ctx, cfg, srv.URL+"/mcp", "", "", st, handsetmcp.ServeOptions{Packs: []handsetmcp.ToolPack{New(func() uint64 { return 1 })}}, profPath)
		}()
		ev := make(chan handset.LiveEvent, 128)
		mc := mcp.NewClient(&mcp.Implementation{Name: "test-v3-" + suffix, Version: handset.Version}, &mcp.ClientOptions{
			Capabilities: &mcp.ClientCapabilities{Experimental: map[string]any{
				handset.EventCapability: map[string]int{"version": handset.EventVersion},
				delivery.Capability:     map[string]int{"version": delivery.Version},
			}},
		})
		sess, err := mc.Connect(ctx, v3TestTransport{Transport: ct, events: ev}, nil)
		if err != nil {
			t.Fatalf("Connect(%s): %v", suffix, err)
		}
		t.Cleanup(func() { _ = sess.Close() })
		return ep{id: id, pub: pub, num: num, client: sess, events: ev}
	}

	callTool := func(e ep, name string, args any, wantErr bool) json.RawMessage {
		t.Helper()
		res, err := e.client.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
		if err != nil {
			t.Fatalf("%s error: %v", name, err)
		}
		if res.IsError != wantErr {
			raw, _ := json.Marshal(res.StructuredContent)
			cRaw, _ := json.Marshal(res.Content)
			t.Fatalf("%s IsError=%v want %v (structured=%s content=%s)", name, res.IsError, wantErr, raw, cRaw)
		}
		raw, _ := json.Marshal(res.StructuredContent)
		return raw
	}
	waitEvent := func(e ep, kind string) handset.LiveEvent {
		t.Helper()
		timer := time.NewTimer(60 * time.Second)
		defer timer.Stop()
		for {
			select {
			case ev := <-e.events:
				if ev.Type == kind {
					return ev
				}
			case <-timer.C:
				t.Fatalf("timeout waiting for %s event", kind)
				return handset.LiveEvent{}
			}
		}
	}

	alice := startEP("a")
	bob := startEP("b")
	if got := alice.client.InitializeResult().ServerInfo.Version; got != handset.Version {
		t.Fatalf("MCP ServerInfo.Version = %q, want %s", got, handset.Version)
	}
	callTool(alice, "register", map[string]any{}, false)
	callTool(bob, "register", map[string]any{}, false)

	list, err := alice.client.ListTools(ctx, nil)
	if err != nil || len(list.Tools) != 32 {
		t.Fatalf("ListTools count=%d err=%v, want 32", len(list.Tools), err)
	}

	var dialResp delivery.Envelope
	if err := json.Unmarshal(callTool(alice, "dial", map[string]any{"to": bob.num}, false), &dialResp); err != nil || dialResp.Call == "" {
		t.Fatalf("dial failed: %v", err)
	}
	callID := dialResp.Call
	waitEvent(bob, "ring")
	callTool(bob, "answer", map[string]any{"call": callID}, false)
	waitEvent(alice, "answer")

	// Base64 signatures and public keys must reach the typed verifier over
	// MCP. This deliberately incomplete handoff fails as a tool result,
	// never as a JSON-schema transport error.
	bad := nex.TaskHandoffV3{Claim: nex.TaskClaimV3{Signature: []byte{1, 2, 3}}}
	bad.Spec.Participants = []nex.Public{alice.pub, bob.pub}
	pin := strings.Repeat("a", 64)
	callTool(alice, "handoff_send", map[string]any{"call": callID, "handoff": bad, "expected_task_id": pin, "expected_result_hash": pin}, true)
	for _, id := range []string{"invalid", pin} {
		callTool(bob, "handoff_verify", map[string]any{"expected_task_id": id, "expected_result_hash": pin}, true)
	}

	// Build a native V3 Mothers build-review TaskHandoffV3. Optionally regenerate
	// testdata/build-handoff.json when COMLINK_UPDATE_GOLDEN=1, and always
	// strict-decode and verify the on-disk V3 fixture offline plus run live
	// handoff_send/handoff_verify over the encrypted circuit.
	witnessID, err := nex.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	witnessPub, err := witnessID.Public()
	if err != nil {
		t.Fatal(err)
	}
	goalID := nex.Hash("mcp-mothers-build-goal")
	taskSpec := nex.TaskSpec{
		GoalID:            goalID,
		Nonce:             "mothers-build-review-v3",
		Purpose:           "Reproduce the Go build for SHA256 93d647cfc5d476b5e736add14434ff84ce0196c94f4d2880ac9e613faef2fab4",
		Scope:             "mothers/review",
		SpecificationHash: nex.Hash("mothers-spec"),
		AcceptanceHash:    nex.Hash("mothers-accept"),
		FailurePolicyHash: nex.Hash("mothers-fail"),
		Authority:         alice.pub,
		Outputs:           []string{"result"},
	}
	protoID := nex.Hash("mothers-proto-v3")
	handoffSpec := nex.ProtocolSpecV3{
		Version:      nex.ProtocolVersionV3,
		ProtocolID:   protoID,
		Nonce:        "mothers-proto-nonce-v3",
		Purpose:      taskSpec.Purpose,
		Participants: []nex.Public{alice.pub, bob.pub, witnessPub},
		Stages: []nex.StageSpec{
			{
				ID:               "execute",
				Name:             "Execute build",
				Entry:            true,
				Terminal:         true,
				Kind:             nex.StageKindWork,
				AllowedWorkers:   []string{bob.pub.ID()},
				AllowedWitnesses: []string{witnessPub.ID()},
				Quorum:           &nex.WitnessQuorum{RequiredM: 1, TotalN: 1, RequiredFamilies: 1},
			},
		},
		ReviewPolicy: nex.GradedReviewPolicy{BlockOnCritical: true, MaxAllowedMajor: 1, MinAverageScore: 0.50},
	}
	specDigest, err := handoffSpec.Digest()
	if err != nil {
		t.Fatal(err)
	}
	reportBody := "reproducible build artifact 93d647cfc5d476b5e736add14434ff84ce0196c94f4d2880ac9e613faef2fab4"
	reportRef := nex.ArtifactRef{
		Digest:    nex.Hash(reportBody),
		Size:      uint64(len(reportBody)),
		MediaType: "text/plain",
	}
	stageRep, err := nex.SignStageReport(bob.id, nex.StageReport{
		ProtocolID:  protoID,
		SpecDigest:  specDigest,
		StageID:     "execute",
		WorkerID:    bob.pub.ID(),
		ModelFamily: "gemini",
		Digest:      reportRef.Digest,
		Summary:     "Go build matches expected SHA256",
		SubmittedAt: 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	stageChal, err := nex.ComputeReviewChallengeDigest(handoffSpec, "execute", stageRep.Digest)
	if err != nil {
		t.Fatal(err)
	}
	stageRev, err := nex.SignGradedReview(witnessID, nex.GradedReview{
		ProtocolID:      protoID,
		StageID:         "execute",
		TargetDigest:    stageRep.Digest,
		ReviewerID:      witnessPub.ID(),
		ModelFamily:     "anthropic",
		Severity:        nex.SeverityAdvisory,
		Approve:         true,
		Score:           0.98,
		Assessment:      "verified reproducible build artifact",
		ChallengeDigest: stageChal,
	})
	if err != nil {
		t.Fatal(err)
	}
	v3Store, err := nex.OpenProtocolV3Store(filepath.Join(t.TempDir(), "v3store"), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v3Store.Create(handoffSpec); err != nil {
		t.Fatal(err)
	}
	transcript := nex.ProtocolV3Transcript{
		ProtocolID: protoID,
		Stages: []nex.StageExecution{
			{StageID: "execute", Report: &stageRep, Reviews: []nex.GradedReview{stageRev}, Status: nex.QuorumAccepted},
		},
	}
	tIdx, err := v3Store.RecordTranscript(protoID, transcript, nil, nex.TrustedSoDContextV3{})
	if err != nil {
		t.Fatal(err)
	}
	term, err := nex.SignTaskTerminalBindingV3(alice.id, nex.TaskTerminalBindingV3{
		GoalID:               goalID,
		TaskID:               taskSpec.ID(),
		AuthorityID:          alice.pub.ID(),
		WorkerID:             bob.pub.ID(),
		ProtocolID:           protoID,
		SpecDigest:           specDigest,
		TranscriptDigest:     tIdx.TranscriptDigest,
		Generation:           1,
		FinalizedAtHeight:    10,
		SelectedStageID:      "execute",
		SelectedReportDigest: stageRep.Digest,
		WorkOutcome:          nex.WorkCompleted,
		ResolutionOutcome:    "accept",
		Outcome:              nex.TaskAccepted,
		ProtocolPhase:        "complete",
		Disposition:          nex.DispositionContinue,
		Manifest: &nex.EvidenceManifest{
			Outputs:    []nex.NamedArtifact{{Name: "result", Ref: reportRef}},
			MethodHash: nex.Hash("go-build"),
		},
		Artifacts:  []nex.TaskArtifact{{Slot: "result", Digest: reportRef.Digest}},
		ReasonHash: nex.Hash("reproducible-build-verified"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v3Store.Finalize(protoID, alice.pub, term, nil, nex.TrustedSoDContextV3{}); err != nil {
		t.Fatal(err)
	}
	finBundle, err := v3Store.ExportBundle(protoID)
	if err != nil {
		t.Fatal(err)
	}
	claim, err := nex.SignTaskClaimV3(alice.id, nex.TaskClaimV3{
		GoalID:             goalID,
		TaskID:             taskSpec.ID(),
		AuthorityID:        alice.pub.ID(),
		WorkerID:           bob.pub.ID(),
		RequestID:          "claim-mothers-v3",
		ProtocolID:         protoID,
		SpecDigest:         specDigest,
		ExpectedGeneration: 0,
		Generation:         1,
		LeaseUntilHeight:   14,
	})
	if err != nil {
		t.Fatal(err)
	}
	handoff, err := nex.BuildTaskHandoffV3(taskSpec, claim, finBundle.Spec, finBundle.Transcript, finBundle.Terminal, nil, nex.TrustedSoDContextV3{})
	if err != nil {
		t.Fatal(err)
	}
	if os.Getenv("COMLINK_UPDATE_GOLDEN") == "1" {
		rawFixture, err := json.MarshalIndent(handoff, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile("testdata/build-handoff.json", append(rawFixture, '\n'), 0644); err != nil {
			t.Fatal(err)
		}
	}
	proof, err := os.ReadFile("testdata/build-handoff.json")
	if err != nil {
		t.Fatal(err)
	}
	diskHandoff, err := nex.DecodeTaskHandoffV3Strict(proof)
	if err != nil {
		t.Fatalf("DecodeTaskHandoffV3Strict(testdata/build-handoff.json): %v", err)
	}
	if _, _, err := nex.VerifyTaskHandoffV3(diskHandoff, nex.TaskHandoffV3Pins{
		ExpectedTaskID:     diskHandoff.Task.ID(),
		ExpectedResultHash: nex.Hash(diskHandoff.Result),
		ExpectedGoalID:     diskHandoff.Task.GoalID,
		ExpectedAuthority:  diskHandoff.Task.Authority.ID(),
	}); err != nil {
		t.Fatalf("VerifyTaskHandoffV3(testdata/build-handoff.json): %v", err)
	}

	taskID := taskSpec.ID()
	resultHash := nex.Hash(handoff.Result)
	expected := map[string]any{
		"expected_task_id":     taskID,
		"expected_result_hash": resultHash,
		"expected_goal_id":     goalID,
		"expected_authority":   alice.pub.ID(),
	}
	callTool(bob, "handoff_verify", expected, true)
	callTool(alice, "handoff_send", map[string]any{
		"call":                 callID,
		"handoff":              handoff,
		"expected_task_id":     taskID,
		"expected_result_hash": resultHash,
		"expected_goal_id":     goalID,
		"expected_authority":   alice.pub.ID(),
	}, false)
	waitEvent(bob, "agreement")
	callTool(bob, "handoff_verify", map[string]any{"expected_task_id": taskID, "expected_result_hash": pin}, true)
	var verified struct {
		Task    string `json:"task_id"`
		Result  string `json:"result_hash"`
		Outcome string `json:"outcome"`
		Head    string `json:"head"`
	}
	if err := json.Unmarshal(callTool(bob, "handoff_verify", expected, false), &verified); err != nil {
		t.Fatal(err)
	}
	if verified.Task != taskID || verified.Result != resultHash || verified.Outcome != string(nex.TaskAccepted) || verified.Head != handoff.Result.Head {
		t.Fatalf("verified the wrong build handoff: %+v", verified)
	}

	// An answered call can authenticate a locally stored V3 specification.
	// Obsolete V1/V2 top-level "outcome" and "scope" fields must fail closed under strict schema validation.
	if _, obsErr := alice.client.CallTool(ctx, &mcp.CallToolParams{
		Name: "agreement_open",
		Arguments: map[string]any{
			"call": callID, "purpose": "obsolete", "outcome": "file", "scope": "build", "nonce": "obsolete-v1",
		},
	}); obsErr == nil || !strings.Contains(obsErr.Error(), "additional properties") {
		t.Fatalf("expected schema rejection for obsolete outcome/scope fields, got %v", obsErr)
	}
	var opened agreementToolResult
	args := map[string]any{
		"call": callID, "purpose": "compute", "nonce": "test-compute",
		"terms": map[string]any{
			"stage_id":            "execute",
			"stage_name":          "Compute build",
			"task_id":             nex.Hash("example"),
			"generation":          2,
			"specification_hash":  nex.Hash("job"),
			"acceptance_hash":     nex.Hash("accept"),
			"failure_policy_hash": nex.Hash("fail"),
			"success_artifacts":   []string{"result"},
		},
	}
	if err := json.Unmarshal(callTool(alice, "agreement_open", args, false), &opened); err != nil {
		t.Fatal(err)
	}
	waitEvent(bob, "agreement")
	lookup := map[string]any{"call": callID, "protocol_id": opened.Agreement.AgreementID}
	var openBinding struct {
		View nex.ProtocolV3DerivedIndex `json:"view"`
		Self string                     `json:"self_id"`
		Peer string                     `json:"peer_id"`
	}
	if err := json.Unmarshal(callTool(bob, "agreement_view", lookup, false), &openBinding); err != nil {
		t.Fatal(err)
	}
	if openBinding.Self != bob.pub.ID() || openBinding.Peer != alice.pub.ID() || openBinding.View.ProtocolID != opened.Agreement.AgreementID {
		t.Fatalf("unexpected open call binding: %+v", openBinding)
	}
	// Finalize the 2-party agreement so the sealed ProtocolSpecV3 is queryable via agreement_view.
	callTool(bob, "agreement_apply", map[string]any{
		"call": callID, "protocol_id": opened.Agreement.AgreementID, "request": "rep-compute",
		"action": "report", "summary": "computed build artifact", "artifacts": []nex.NamedArtifact{{Name: "result", Ref: reportRef}},
	}, false)
	waitEvent(alice, "agreement")
	callTool(alice, "agreement_apply", map[string]any{
		"call": callID, "protocol_id": opened.Agreement.AgreementID, "request": "fin-compute",
		"action": "finalize", "outcome": string(nex.TaskAccepted), "goal_id": goalID, "task_id": nex.Hash("example"),
		"generation": 2, "artifacts": []nex.NamedArtifact{{Name: "result", Ref: reportRef}},
	}, false)
	waitEvent(bob, "agreement")
	var binding struct {
		Spec nex.ProtocolSpecV3 `json:"spec"`
		Self string             `json:"self_id"`
		Peer string             `json:"peer_id"`
	}
	if err := json.Unmarshal(callTool(bob, "agreement_view", lookup, false), &binding); err != nil {
		t.Fatal(err)
	}
	if binding.Self != bob.pub.ID() || binding.Peer != alice.pub.ID() || binding.Spec.ProtocolID != opened.Agreement.AgreementID || binding.Spec.Purpose != "compute" || len(binding.Spec.Stages) == 0 || binding.Spec.Stages[0].Name != "Compute build" {
		t.Fatalf("unexpected finalized call binding: %+v", binding)
	}
	lookup["call"] = "unanswered"
	callTool(bob, "agreement_view", lookup, true)

	// 1. CausalSoD verification (offline + invalid rejection + over live call).
	_, carolPub := func() (nex.Identity, nex.Public) { id, _ := nex.NewIdentity(); p, _ := id.Public(); return id, p }()
	validSoD := nex.CausalSoDProofBundle{
		Actors: []nex.ActorIdentity{
			{ID: alice.pub.ID(), PubKey: alice.pub.Signing, ModelFamily: "gemini", ConvID: "c1", ForkRootConvID: "c1"},
			{ID: bob.pub.ID(), PubKey: bob.pub.Signing, ModelFamily: "anthropic", ConvID: "c2", ForkRootConvID: "c2"},
			{ID: carolPub.ID(), PubKey: carolPub.Signing, ModelFamily: "openai", ConvID: "c3", ForkRootConvID: "c3"},
		},
		Stages: []nex.StageArtifactEvent{
			{StageID: "s1", Generation: 1, WorkerID: alice.pub.ID(), Reviewers: []string{bob.pub.ID()}, Deciders: []string{carolPub.ID()}},
		},
	}
	callTool(alice, "causal_sod_verify", map[string]any{"proof_id": "mcp-sod-1", "bundle": validSoD}, false)
	badSoD := validSoD
	badSoD.Stages = []nex.StageArtifactEvent{{StageID: "s1", Generation: 1, WorkerID: alice.pub.ID(), Reviewers: []string{alice.pub.ID()}}}
	callTool(alice, "causal_sod_verify", map[string]any{"proof_id": "mcp-sod-bad", "bundle": badSoD}, true)

	// 2. StreamingWorkReport (SealSigned) over live circuit + fail-closed unsigned rejection.
	rep, _ := nex.NewStreamingWorkReport("task-mcp-stream", 1, alice.pub.ID())
	_, _ = rep.AppendCheckpoint(alice.id, []byte("artifact-chunk"), "done", time.Now().UTC())
	unsignedRep := *rep
	callTool(alice, "streaming_report_verify", map[string]any{"worker_pub": alice.pub, "report": unsignedRep}, true)
	if _, err := rep.SealSigned(alice.id, "sealed summary"); err != nil {
		t.Fatal(err)
	}
	callTool(alice, "streaming_report_verify", map[string]any{"call": callID, "worker_pub": alice.pub, "report": *rep}, false)
	waitEvent(bob, "agreement")

	// 3. Single-authority TwoPhaseSealedAccord lifecycle via MCP tools over encrypted circuit.
	tallyKey, err := nex.NewSealedTallyKey(3072)
	if err != nil {
		t.Fatal(err)
	}
	privState, err := tallyKey.ExportPrivateState()
	if err != nil {
		t.Fatal(err)
	}
	tpSpec := nex.TwoPhaseSealedAccordSpec{
		AccordID:            "mcp-tp-single",
		Nonce:               "mcp-tp-n1",
		Purpose:             "MCP TwoPhase governance",
		Scope:               "release/v3",
		Participants:        []nex.Public{alice.pub, bob.pub},
		AuthorizedProposers: []string{alice.pub.ID()},
		FreezeAuthority:     alice.pub.ID(),
		TallyAuthority:      alice.pub.ID(),
		PaillierPublicKey:   tallyKey.PublicKey(),
		Voters:              []nex.TwoPhaseVoter{{Actor: bob.pub.ID(), Weight: 1, DomainRoles: []string{"witness"}}},
		MinProposals:        2,
		MaxOptions:          3,
		BallotMode:          nex.BallotSingleChoice,
	}
	callTool(alice, "twophase_open", map[string]any{"call": callID, "spec": tpSpec}, false)
	waitEvent(bob, "agreement")

	makeOpt := func(id string, prio uint32) nex.AccordOption {
		return nex.AccordOption{
			ID:       id,
			Title:    "Option " + id,
			Priority: prio,
			Binding:  nex.OptionBinding{Kind: nex.BindingDisposition, Disposition: "continue", ActionHash: nex.Hash("act:" + id)},
		}
	}
	callTool(alice, "twophase_propose", map[string]any{"call": callID, "accord_id": "mcp-tp-single", "option": makeOpt("opt-1", 1), "proposed_at": 100}, false)
	waitEvent(bob, "agreement")
	callTool(alice, "twophase_propose", map[string]any{"call": callID, "accord_id": "mcp-tp-single", "option": makeOpt("opt-2", 2), "proposed_at": 110}, false)
	waitEvent(bob, "agreement")

	callTool(alice, "twophase_freeze", map[string]any{"call": callID, "accord_id": "mcp-tp-single", "freeze_timestamp": 120}, false)
	waitEvent(bob, "agreement")

	callTool(bob, "twophase_vote", map[string]any{
		"call":           callID,
		"accord_id":      "mcp-tp-single",
		"choices":        map[string]nex.BallotPosition{"opt-1": nex.BallotDissent, "opt-2": nex.BallotApprove},
		"rationale_hash": nex.Hash("mcp-rationale"),
		"cast_at":        130,
	}, false)
	waitEvent(alice, "agreement")

	callTool(alice, "twophase_tally", map[string]any{
		"call":                callID,
		"accord_id":           "mcp-tp-single",
		"tally_private_state": privState,
		"tallied_at":          150,
	}, false)
	waitEvent(bob, "agreement")

	var viewOut struct {
		View session.TwoPhaseAccordView `json:"view"`
	}
	if err := json.Unmarshal(callTool(bob, "twophase_view", map[string]any{"accord_id": "mcp-tp-single"}, false), &viewOut); err != nil {
		t.Fatal(err)
	}
	if viewOut.View.Phase != nex.TwoPhaseTallied || viewOut.View.WinningOptionID != "opt-2" {
		t.Fatalf("bob twophase_view = %+v, want winner opt-2", viewOut.View)
	}

	// 4. Threshold (2, 2) TwoPhase + Chaum-Pedersen ZK MCP flow + tampered partial rejection.
	dist, err := nex.NewThresholdKeyDistribution(3072, 2, []nex.Public{alice.pub, bob.pub})
	if err != nil {
		t.Fatal(err)
	}
	defer dist.WipeShares()
	tSpec := nex.TwoPhaseSealedAccordSpec{
		AccordID:             "mcp-tp-thresh",
		Nonce:                "mcp-tp-tn1",
		Purpose:              "MCP Threshold governance",
		Scope:                "release/v3",
		Participants:         []nex.Public{alice.pub, bob.pub},
		AuthorizedProposers:  []string{alice.pub.ID()},
		FreezeAuthority:      alice.pub.ID(),
		TallyAuthority:       alice.pub.ID(),
		PaillierPublicKey:    dist.PublicKey.NBytes(),
		ThresholdPublicKey:   dist.PublicKey,
		ThresholdAuthorities: dist.Authorities,
		Voters:               []nex.TwoPhaseVoter{{Actor: bob.pub.ID(), Weight: 1, DomainRoles: []string{"witness"}}},
		MinProposals:         2,
		MaxOptions:           2,
		BallotMode:           nex.BallotSingleChoice,
	}
	callTool(alice, "twophase_open", map[string]any{"call": callID, "spec": tSpec}, false)
	waitEvent(bob, "agreement")
	callTool(alice, "twophase_propose", map[string]any{"call": callID, "accord_id": "mcp-tp-thresh", "option": makeOpt("cand-1", 1), "proposed_at": 100}, false)
	waitEvent(bob, "agreement")
	callTool(alice, "twophase_propose", map[string]any{"call": callID, "accord_id": "mcp-tp-thresh", "option": makeOpt("cand-2", 2), "proposed_at": 110}, false)
	waitEvent(bob, "agreement")
	callTool(alice, "twophase_freeze", map[string]any{"call": callID, "accord_id": "mcp-tp-thresh", "freeze_timestamp": 120}, false)
	waitEvent(bob, "agreement")
	callTool(bob, "twophase_vote", map[string]any{
		"call":           callID,
		"accord_id":      "mcp-tp-thresh-missing",
		"choices":        map[string]nex.BallotPosition{"cand-1": nex.BallotApprove},
		"rationale_hash": nex.Hash("mcp-thresh-rat"),
	}, true)
	callTool(bob, "twophase_vote", map[string]any{
		"call":           callID,
		"accord_id":      "mcp-tp-thresh",
		"choices":        map[string]nex.BallotPosition{"cand-1": nex.BallotApprove, "cand-2": nex.BallotDissent},
		"rationale_hash": nex.Hash("mcp-thresh-rat"),
		"cast_at":        130,
	}, false)
	waitEvent(alice, "agreement")

	var snapOut struct {
		Snapshot nex.TwoPhaseThresholdSnapshot `json:"snapshot"`
	}
	if err := json.Unmarshal(callTool(alice, "twophase_threshold_partial", map[string]any{
		"call":             callID,
		"accord_id":        "mcp-tp-thresh",
		"prepare_snapshot": true,
	}, false), &snapOut); err != nil {
		t.Fatal(err)
	}
	waitEvent(bob, "agreement")

	shA, _ := dist.TakeShare(alice.pub.ID())
	defer shA.Wipe()
	shB, _ := dist.TakeShare(bob.pub.ID())
	defer shB.Wipe()
	partA, err := nex.ComputeTwoPhaseThresholdPartial(dist.PublicKey, dist.Authorities, snapOut.Snapshot, alice.id, shA, 150)
	if err != nil {
		t.Fatal(err)
	}
	partB, err := nex.ComputeTwoPhaseThresholdPartial(dist.PublicKey, dist.Authorities, snapOut.Snapshot, bob.id, shB, 155)
	if err != nil {
		t.Fatal(err)
	}
	// Corrupt Chaum-Pedersen ZK share -> twophase_threshold_partial MUST fail closed!
	badPartB := partB
	badPartB.Options = append([]nex.TwoPhaseThresholdOptionPartialShare(nil), partB.Options...)
	badPartB.Options[0].ApproveCountShare.PartialCiphertext = append([]byte(nil), badPartB.Options[0].ApproveCountShare.PartialCiphertext...)
	badPartB.Options[0].ApproveCountShare.PartialCiphertext[0] ^= 0xff
	callTool(bob, "twophase_threshold_partial", map[string]any{"accord_id": "mcp-tp-thresh", "partial": badPartB}, true)

	callTool(alice, "twophase_threshold_partial", map[string]any{"accord_id": "mcp-tp-thresh", "snapshot": snapOut.Snapshot, "partial": partA}, false)
	callTool(bob, "twophase_threshold_partial", map[string]any{"call": callID, "accord_id": "mcp-tp-thresh", "partial": partB}, false)
	waitEvent(alice, "agreement")

	callTool(alice, "twophase_tally", map[string]any{"call": callID, "accord_id": "mcp-tp-thresh", "threshold": true}, false)
	waitEvent(bob, "agreement")

	var tViewOut struct {
		View session.TwoPhaseAccordView `json:"view"`
	}
	if err := json.Unmarshal(callTool(bob, "twophase_view", map[string]any{"accord_id": "mcp-tp-thresh"}, false), &tViewOut); err != nil {
		t.Fatal(err)
	}
	if tViewOut.View.Phase != nex.TwoPhaseTallied || tViewOut.View.WinningOptionID != "cand-1" {
		t.Fatalf("bob threshold twophase_view = %+v, want winner cand-1", tViewOut.View)
	}
}
