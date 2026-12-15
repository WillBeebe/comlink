package nexumtools_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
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

type liveTransport struct {
	mcp.Transport
	events chan handset.LiveEvent
}

func (t liveTransport) Connect(ctx context.Context) (mcp.Connection, error) {
	c, err := t.Transport.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return &liveConnection{Connection: c, events: t.events}, nil
}

type liveConnection struct {
	mcp.Connection
	events chan handset.LiveEvent
	seq    uint64
}

func (c *liveConnection) Read(ctx context.Context) (jsonrpc.Message, error) {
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
		if r.ID.IsValid() || json.Unmarshal(r.Params, &event) != nil || event.Version != 1 || event.Seq != c.seq+1 {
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

// TestRealV2TermsWitnessAndPeerConvergence proves Section 3 Gaps 1, 2, 3, and 6
// end-to-end across three isolated MCP handsets over a real Go Gateway + BEAM switch:
//  1. Real immutable V2 Terms (task_id, generation, spec/acceptance hashes, deadlines, slots),
//     plus closed-fail refusal when reusing the same nonce with modified terms.
//  2. Authoritative read-only host clock wired through ServeTransportWithOptions + nexumtools.
//  3. Genuine 3-party independent witness: Initiator opens with Worker, then dials Witness
//     and runs request-less agreement_reconcile (even though Initiator's local Outbox items
//     are already StatusResolved!) to propagate exact open + admit + report envelopes,
//     obtains Witness's signed review, and converges all three endpoints.
//  4. Cryptographic kindAck peer_convergence verification on agreement_view.
func TestRealV2TermsWitnessAndPeerConvergence(t *testing.T) {
	codecPath, switchPath := os.Getenv("COMLINK_TEST_CODEC"), os.Getenv("COMLINK_TEST_SWITCH")
	if codecPath == "" || switchPath == "" {
		t.Skip("COMLINK_TEST_CODEC and COMLINK_TEST_SWITCH required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	var trustedHeight atomic.Uint64
	trustedHeight.Store(2)

	mother, err := circuit.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	motherPub, _ := mother.Public()
	roots := map[string]string{"mother00": base64.StdEncoding.EncodeToString(motherPub.Signing)}
	gw, err := exchange.New(ctx, switchPath, codecPath, roots)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(gw.Close)
	token := circuit.RandomID()
	srv := httptest.NewServer(gw.Handler(token))
	t.Cleanup(srv.Close)

	dir := t.TempDir()
	type ep struct {
		client *mcp.ClientSession
		events chan handset.LiveEvent
		number string
		pub    nex.Public
	}

	startEP := func(suffix string) ep {
		id, _ := circuit.NewIdentity()
		pub, _ := id.Public()
		num := "mother00" + strings.Repeat(suffix, 120)
		cred, _ := circuit.Mint(mother, num, pub)
		cfg := handset.Config{Identity: id, Credential: cred, Roots: roots}
		profPath := filepath.Join(dir, suffix+".json")
		rawCfg, _ := json.Marshal(cfg)
		if err := os.WriteFile(profPath, rawCfg, 0600); err != nil {
			t.Fatal(err)
		}

		clientTrans, serverTrans := mcp.NewInMemoryTransports()
		go func() {
			_ = handsetmcp.ServeTransportWithOptions(ctx, cfg, srv.URL+"/mcp", token, "", serverTrans, handsetmcp.ServeOptions{
				Packs: []handsetmcp.ToolPack{nexumtools.New(trustedHeight.Load)},
			}, profPath)
		}()

		evCh := make(chan handset.LiveEvent, 64)
		mc := mcp.NewClient(&mcp.Implementation{Name: "v2-witness-agent-" + suffix, Version: "1"}, &mcp.ClientOptions{
			Capabilities: handset.RuntimeCapabilities(),
		})
		sess, err := mc.Connect(ctx, liveTransport{Transport: clientTrans, events: evCh}, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = sess.Close() })
		return ep{client: sess, events: evCh, number: num, pub: pub}
	}

	initiator := startEP("i")
	worker := startEP("w")
	witness := startEP("v")

	callTool := func(who ep, name string, args any, wantErr bool) map[string]any {
		t.Helper()
		res, err := who.client.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
		if err != nil {
			t.Fatalf("%s.%s transport err: %v", who.number[:12], name, err)
		}
		if res.IsError != wantErr {
			raw, _ := json.Marshal(res.Content)
			t.Fatalf("%s.%s IsError=%v want=%v content=%s", who.number[:12], name, res.IsError, wantErr, raw)
		}
		var out map[string]any
		raw, _ := json.Marshal(res.StructuredContent)
		_ = json.Unmarshal(raw, &out)
		return out
	}

	waitCallEvent := func(who ep, callID, kind string) handset.LiveEvent {
		t.Helper()
		tm := time.NewTimer(8 * time.Second)
		defer tm.Stop()
		for {
			select {
			case ev := <-who.events:
				if (callID == "" || ev.Call == callID) && ev.Type == kind {
					return ev
				}
			case <-tm.C:
				t.Fatalf("timeout waiting for %s on call %s", kind, callID)
				return handset.LiveEvent{}
			}
		}
	}

	dialAndAnswer := func(caller, callee ep) string {
		dOut := callTool(caller, "dial", map[string]any{"to": callee.number}, false)
		callID, _ := dOut["call"].(string)
		waitCallEvent(callee, callID, "ring")
		callTool(callee, "answer", map[string]any{"call": callID}, false)
		waitCallEvent(caller, callID, "answer")
		return callID
	}

	hangupBoth := func(caller, callee ep, callID string) {
		callTool(caller, "hangup", map[string]any{"call": callID}, false)
		waitCallEvent(callee, callID, "hangup")
	}

	for _, who := range []ep{initiator, worker, witness} {
		callTool(who, "register", map[string]any{}, false)
	}

	// 1. Open V2 3-party agreement on Call 1 (Initiator <-> Worker), naming Witness!
	callIW1 := dialAndAnswer(initiator, worker)
	taskID := nex.Hash("ollama-task-format-1")
	terms := session.Terms{
		Version:           nex.ProtocolVersionV2,
		TaskID:            taskID,
		Generation:        1,
		SpecificationHash: nex.Hash("source:a5864fcb33969705de3c0ebfedf4b2a16c970bcc;scope:format"),
		AcceptanceHash:    nex.Hash("must-pass-seatbelt-go-test"),
		FailurePolicyHash: nex.Hash("return-incomplete-preserve-evidence"),
		LimitsHash:        nex.Hash("max_tokens=32768;monetary_usd=0"),
		WorkByHeight:      20,
		ReturnByHeight:    40,
		DissentPolicy:     "block",
		SuccessArtifacts:  []string{"patch_proposal"},
		FailureArtifacts:  []string{"partial_note"},
	}
	openOut := callTool(initiator, "agreement_open", map[string]any{
		"call":    callIW1,
		"purpose": "repair format defect",
		"outcome": "verified scoped diff",
		"scope":   "format/format.go",
		"nonce":   "v2-witness-nonce-1",
		"witness": witness.pub,
		"terms":   terms,
	}, false)
	waitCallEvent(worker, callIW1, "agreement")

	agMap, _ := openOut["agreement"].(map[string]any)
	protoID, _ := agMap["AgreementID"].(string)
	if protoID == "" {
		t.Fatalf("missing AgreementID in %+v", openOut)
	}

	// Reusing the same nonce with altered terms MUST fail closed!
	badTerms := terms
	badTerms.Generation = 2
	callTool(initiator, "agreement_open", map[string]any{
		"call":    callIW1,
		"purpose": "repair format defect",
		"outcome": "verified scoped diff",
		"scope":   "format/format.go",
		"nonce":   "v2-witness-nonce-1",
		"witness": witness.pub,
		"terms":   badTerms,
	}, true)

	// Initiator & Worker admit on Call 1.
	trustedHeight.Store(3)
	callTool(initiator, "agreement_apply", map[string]any{
		"call": callIW1, "protocol_id": protoID, "request": "i-admit", "action": "admit",
	}, false)
	waitCallEvent(worker, callIW1, "agreement")

	trustedHeight.Store(4)
	callTool(worker, "agreement_apply", map[string]any{
		"call": callIW1, "protocol_id": protoID, "request": "w-admit", "action": "admit",
	}, false)
	waitCallEvent(initiator, callIW1, "agreement")
	hangupBoth(initiator, worker, callIW1)

	reconcileAndAwait := func(sender, receiver ep, callID string) int {
		t.Helper()
		rOut := callTool(sender, "agreement_reconcile", map[string]any{"call": callID}, false)
		cnt, _ := rOut["peer_envelopes_sent"].(float64)
		for range int(cnt) {
			waitCallEvent(receiver, callID, "agreement")
		}
		return int(cnt)
	}

	// 2. Initiator dials Witness (Call 2) and calls request-less agreement_reconcile!
	// Even though i-admit is ALREADY StatusResolved locally on Initiator, PendingPeerEnvelopes
	// delivers [open, i-admit, w-admit] in causal order to Witness!
	callIV1 := dialAndAnswer(initiator, witness)
	if sentCount := reconcileAndAwait(initiator, witness, callIV1); sentCount < 3 {
		t.Fatalf("expected >= 3 envelopes synced to witness, got %d", sentCount)
	}

	// Witness admits, then Initiator commits!
	trustedHeight.Store(5)
	callTool(witness, "agreement_apply", map[string]any{
		"call": callIV1, "protocol_id": protoID, "request": "v-admit", "action": "admit",
	}, false)
	waitCallEvent(initiator, callIV1, "agreement")

	trustedHeight.Store(6)
	callTool(initiator, "agreement_apply", map[string]any{
		"call": callIV1, "protocol_id": protoID, "request": "i-commit", "action": "commit",
	}, false)
	waitCallEvent(witness, callIV1, "agreement")
	hangupBoth(initiator, witness, callIV1)

	// 3. Initiator reconciles [v-admit, i-commit] to Worker (Call 3); Worker submits V2 report with artifact!
	callIW2 := dialAndAnswer(initiator, worker)
	reconcileAndAwait(initiator, worker, callIW2)

	artBytes := []byte(`{"patch":"valid unified diff"}`)
	artSum := sha256.Sum256(artBytes)
	artRef := nex.ArtifactRef{Digest: hex.EncodeToString(artSum[:]), Size: uint64(len(artBytes)), MediaType: "application/json"}

	trustedHeight.Store(8)
	callTool(worker, "agreement_apply", map[string]any{
		"call":        callIW2,
		"protocol_id": protoID,
		"request":     "w-report",
		"action":      "report",
		"outcome":     string(nex.WorkCompleted),
		"stage":       "patch",
		"reason":      "fixed seeded format check",
		"method":      "seatbelt-go-test-v1",
		"artifacts":   []nex.NamedArtifact{{Name: "patch_proposal", Ref: artRef}},
	}, false)
	waitCallEvent(initiator, callIW2, "agreement")
	hangupBoth(initiator, worker, callIW2)

	// 4. Initiator reconciles [i-commit, w-report] to Witness (Call 4); Witness submits review; Initiator resolves accept!
	callIV2 := dialAndAnswer(initiator, witness)
	reconcileAndAwait(initiator, witness, callIV2)

	trustedHeight.Store(10)
	callTool(witness, "agreement_apply", map[string]any{
		"call":        callIV2,
		"protocol_id": protoID,
		"request":     "v-review",
		"action":      "review",
		"assessment":  "verified sha256 artifact and seatbelt test receipt",
		"dissent":     false,
	}, false)
	waitCallEvent(initiator, callIV2, "agreement")

	trustedHeight.Store(11)
	callTool(initiator, "agreement_apply", map[string]any{
		"call":        callIV2,
		"protocol_id": protoID,
		"request":     "i-resolve",
		"action":      "resolve",
		"resolution":  "accept",
		"reason":      "independent witness approved",
	}, false)
	waitCallEvent(witness, callIV2, "agreement")
	hangupBoth(initiator, witness, callIV2)

	// 5. Initiator reconciles [v-review, i-resolve] to Worker (Call 5); Worker returns!
	callIW3 := dialAndAnswer(initiator, worker)
	reconcileAndAwait(initiator, worker, callIW3)

	trustedHeight.Store(12)
	callTool(worker, "agreement_apply", map[string]any{
		"call":        callIW3,
		"protocol_id": protoID,
		"request":     "w-return",
		"action":      "return",
		"uncertainty": "bounded to format package",
		"assumption":  "standard uint64 domain",
		"disposition": "continue",
	}, false)
	waitCallEvent(initiator, callIW3, "agreement")
	// Explicit half-duplex convergence ack on Call 5 before hangup (zero crossing packets!).
	callTool(initiator, "agreement_apply", map[string]any{
		"call": callIW3, "protocol_id": protoID, "request": "i-ack-final", "action": "ack",
	}, false)
	waitCallEvent(worker, callIW3, "agreement")
	hangupBoth(initiator, worker, callIW3)

	// Propagate final w-return to Witness on Call 6 and receive Witness's signed convergence ack!
	callIV3 := dialAndAnswer(initiator, witness)
	reconcileAndAwait(initiator, witness, callIV3)
	callTool(witness, "agreement_apply", map[string]any{
		"call": callIV3, "protocol_id": protoID, "request": "v-ack-final", "action": "ack",
	}, false)
	waitCallEvent(initiator, callIV3, "agreement")
	hangupBoth(initiator, witness, callIV3)

	// 6. Verify all 3 endpoints report phase="complete", work_succeeded=true, identical Head, and peer_convergence!
	var heads []string
	for idx, who := range []ep{initiator, worker, witness} {
		vOut := callTool(who, "agreement_view", map[string]any{"protocol_id": protoID}, false)
		if vOut["work_succeeded"] != true {
			t.Fatalf("endpoint %d work_succeeded=%v want true (%+v)", idx, vOut["work_succeeded"], vOut)
		}
		vMap, _ := vOut["view"].(map[string]any)
		if vMap["Phase"] != "complete" {
			t.Fatalf("endpoint %d phase=%v want complete", idx, vMap["Phase"])
		}
		heads = append(heads, vMap["Head"].(string))
		if idx == 0 {
			convMap, _ := vOut["peer_convergence"].(map[string]any)
			for _, pid := range []string{worker.pub.ID(), witness.pub.ID()} {
				entry, _ := convMap[pid].(map[string]any)
				if entry["converged"] != true {
					t.Fatalf("initiator peer %s not converged: %+v", pid, entry)
				}
			}
		}
	}
	if heads[0] == "" || heads[0] != heads[1] || heads[1] != heads[2] {
		t.Fatalf("diverged protocol heads across initiator/worker/witness: %v", heads)
	}
}
