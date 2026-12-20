package nexumtools

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"

	"github.com/WillBeebe/comlink/delivery"
	"github.com/WillBeebe/comlink/handset"

	"github.com/WillBeebe/nexum/v3/adapter"
	"github.com/WillBeebe/nexum/v3/nex"
	"github.com/WillBeebe/nexum/v3/session"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Go []byte fields on nex.Public marshal as base64 JSON strings rather than JSON arrays.
var agreementOpenSchema = json.RawMessage(`{
 "type":"object",
 "additionalProperties":false,
 "required":["call","purpose","nonce"],
 "properties":{
  "call":{"type":"string"},
  "purpose":{"type":"string"},
  "nonce":{"type":"string"},
  "witness":{
   "type":["object","null"],
   "additionalProperties":false,
   "required":["signing_key","encryption_key"],
   "properties":{
    "signing_key":{"type":"string","maxLength":44},
    "encryption_key":{"type":"string","maxLength":44}
   }
  },
  "witnesses":{
   "type":["array","null"],
   "maxItems":8,
   "items":{
    "type":"object",
    "additionalProperties":false,
    "required":["signing_key","encryption_key"],
    "properties":{
     "signing_key":{"type":"string","maxLength":44},
     "encryption_key":{"type":"string","maxLength":44}
    }
   }
  },
  "terms":{
   "type":["object","null"],
   "additionalProperties":false,
   "properties":{
    "protocol_id":{"type":"string"},
    "stage_id":{"type":"string"},
    "stage_name":{"type":"string"},
    "task_id":{"type":"string"},
    "generation":{"type":"integer","minimum":0},
    "specification_hash":{"type":"string"},
    "acceptance_hash":{"type":"string"},
    "failure_policy_hash":{"type":"string"},
    "required_witnesses_m":{"type":"integer","minimum":0},
    "required_families":{"type":"integer","minimum":0},
    "require_strict_cross_family":{"type":"boolean"},
    "block_on_critical":{"type":["boolean","null"]},
    "max_allowed_major":{"type":"integer","minimum":0},
    "min_average_score":{"type":"number"},
    "success_artifacts":{"type":["array","null"],"items":{"type":"string"}},
    "failure_artifacts":{"type":["array","null"],"items":{"type":"string"}}
   }
  }
 }
}`)

type agreementToolResult struct {
	Agreement         adapter.AuthenticatedResponse      `json:"agreement"`
	Delivery          *delivery.Envelope                 `json:"delivery,omitempty"`
	Phase             string                             `json:"phase,omitempty"`
	WorkSucceeded     bool                               `json:"work_succeeded"`
	PeerEnvelopesSent int                                `json:"peer_envelopes_sent,omitempty"`
	PeerConvergence   map[string]session.PeerSyncSummary `json:"peer_convergence,omitempty"`
}

func addAgreementTools(server *mcp.Server, get func() (*handset.Phone, error), getSess func() *session.Session) {
	mcp.AddTool(server, &mcp.Tool{Name: "agreement_open", InputSchema: agreementOpenSchema, Description: "Create a native V3 two-party, three-party, or multi-witness (up to 8 witnesses) ProtocolSpecV3 agreement with the peer on an answered call and send the spec. Work and evidence, not communication consent. Same nonce retries the identical spec; altered terms on the same nonce fail closed. Optional terms parameterize ProtocolID, stage ID/name, task_id, generation, review policy/quorum, content-addressed hashes, and artifact slots."}, func(ctx context.Context, _ *mcp.CallToolRequest, in struct {
		Call      string         `json:"call"`
		Purpose   string         `json:"purpose"`
		Nonce     string         `json:"nonce"`
		Witness   *nex.Public    `json:"witness,omitempty"`
		Witnesses []nex.Public   `json:"witnesses,omitempty"`
		Terms     *session.Terms `json:"terms,omitempty"`
	}) (*mcp.CallToolResult, any, error) {
		if in.Witness != nil && len(in.Witnesses) > 0 {
			return agreementFailed(in.Call, errors.New("specify witness or witnesses, not both"))
		}
		p, sess, peer, _, err := agreementCall(get, getSess, in.Call)
		if err != nil {
			return agreementFailed(in.Call, err)
		}
		witnesses := in.Witnesses
		if in.Witness != nil {
			witnesses = []nex.Public{*in.Witness}
		}
		resp, raw, err := sess.OpenMultiWitnessTerms(peer, witnesses, in.Purpose, in.Nonce, in.Terms)
		if err != nil {
			return agreementFailed(in.Call, err)
		}
		env, err := sendAgreement(ctx, p, in.Call, raw)
		out := agreementToolResult{Agreement: resp, Delivery: &env, Phase: resp.Phase}
		fillAgreementView(sess, resp.AgreementID, &out)
		if err != nil {
			return agreementErrorResult(out, err)
		}
		return agreementResult(out)
	})
	agreementApplySchema := v3ToolSchema([]string{"call", "protocol_id", "request", "action"}, map[string]map[string]any{
		"call":                 {"type": "string"},
		"protocol_id":          {"type": "string"},
		"request":              {"type": "string"},
		"action":               {"type": "string"},
		"outcome":              {"type": "string"},
		"work_outcome":         {"type": "string"},
		"stage":                {"type": "string"},
		"model_family":         {"type": "string"},
		"summary":              {"type": "string"},
		"digest":               {"type": "string"},
		"disposition":          {"type": "string"},
		"reason":               {"type": "string"},
		"dissent":              {"type": "boolean"},
		"severity":             {"type": "string"},
		"score":                {"type": "number"},
		"assessment":           {"type": "string"},
		"method":               {"type": "string"},
		"claims":               {"type": []string{"array", "null"}, "items": map[string]any{"type": "string"}},
		"inputs":               {"type": []string{"array", "null"}, "items": map[string]any{"type": "object", "additionalProperties": true}},
		"artifacts":            {"type": []string{"array", "null"}, "items": map[string]any{"type": "object", "additionalProperties": true}},
		"incomplete_artifacts": {"type": []string{"array", "null"}, "items": map[string]any{"type": "object", "additionalProperties": true}},
		"goal_id":              {"type": "string"},
		"task_id":              {"type": "string"},
		"generation":           {"type": "integer", "minimum": 0},
		"transcript":           {"type": []string{"object", "null"}, "additionalProperties": true},
		"terminal":             {"type": []string{"object", "null"}, "additionalProperties": true},
		"sod_proof":            {"type": []string{"object", "null"}, "additionalProperties": true},
	})
	mcp.AddTool(server, &mcp.Tool{Name: "agreement_apply", InputSchema: agreementApplySchema, Description: "Prepare a native V3 protocol command once, persist the exact signed bytes, apply them locally, then send those same bytes. Actions: report, review, transcript, finalize, ack. switch_accepted is not a Protocol commit or peer convergence. After unknown, use agreement_reconcile; never replay say and never mint a new request ID for the same command."}, func(ctx context.Context, _ *mcp.CallToolRequest, in struct {
		Call                string                     `json:"call"`
		ProtocolID          string                     `json:"protocol_id"`
		Request             string                     `json:"request"`
		Action              string                     `json:"action"`
		Outcome             nex.TaskOutcome            `json:"outcome,omitempty"`
		WorkOutcome         nex.WorkOutcome            `json:"work_outcome,omitempty"`
		Stage               string                     `json:"stage,omitempty"`
		ModelFamily         string                     `json:"model_family,omitempty"`
		Summary             string                     `json:"summary,omitempty"`
		Digest              string                     `json:"digest,omitempty"`
		Disposition         string                     `json:"disposition,omitempty"`
		Reason              string                     `json:"reason,omitempty"`
		Dissent             bool                       `json:"dissent,omitempty"`
		Severity            nex.ReviewSeverity         `json:"severity,omitempty"`
		Score               float64                    `json:"score,omitempty"`
		Assessment          string                     `json:"assessment,omitempty"`
		Method              string                     `json:"method,omitempty"`
		Claims              []string                   `json:"claims,omitempty"`
		Inputs              []nex.NamedArtifact        `json:"inputs,omitempty"`
		Artifacts           []nex.NamedArtifact        `json:"artifacts,omitempty"`
		IncompleteArtifacts []nex.NamedArtifact        `json:"incomplete_artifacts,omitempty"`
		GoalID              string                     `json:"goal_id,omitempty"`
		TaskID              string                     `json:"task_id,omitempty"`
		Generation          uint64                     `json:"generation,omitempty"`
		Transcript          *nex.ProtocolV3Transcript  `json:"transcript,omitempty"`
		Terminal            *nex.TaskTerminalBindingV3 `json:"terminal,omitempty"`
		SoDProof            *nex.CausalSoDProofBundle  `json:"sod_proof,omitempty"`
	}) (*mcp.CallToolResult, any, error) {
		p, sess, _, dest, err := agreementCall(get, getSess, in.Call)
		if err != nil {
			return agreementFailed(in.Call, err)
		}
		resp, raw, send, err := sess.Apply(session.ApplyInput{
			ProtocolID: in.ProtocolID, Request: in.Request, Action: in.Action, Destination: dest,
			Stage: in.Stage, ModelFamily: in.ModelFamily, Summary: in.Summary, Digest: in.Digest,
			Outcome: in.Outcome, WorkOutcome: in.WorkOutcome, Disposition: in.Disposition,
			Reason: in.Reason, Dissent: in.Dissent, Severity: in.Severity, Score: in.Score,
			Assessment: in.Assessment, Method: in.Method, Claims: in.Claims, Inputs: in.Inputs,
			Artifacts: in.Artifacts, IncompleteArtifacts: in.IncompleteArtifacts, GoalID: in.GoalID,
			TaskID: in.TaskID, Generation: in.Generation, Transcript: in.Transcript,
			Terminal: in.Terminal, SoDProof: in.SoDProof,
		})
		out := agreementToolResult{Agreement: resp, Phase: resp.Phase}
		fillAgreementView(sess, in.ProtocolID, &out)
		if err != nil {
			return agreementErrorResult(out, err)
		}
		if !send {
			return agreementResult(out)
		}
		env, err := sendAgreement(ctx, p, in.Call, raw)
		out.Delivery = &env
		if err != nil {
			return agreementErrorResult(out, err)
		}
		fillAgreementView(sess, in.ProtocolID, &out)
		return agreementResult(out)
	})
	mcp.AddTool(server, &mcp.Tool{Name: "agreement_view", Description: "Read the local Protocol view and per-peer cryptographic convergence status. Supply call to also retrieve the stored specification and participant IDs bound to this answered call. Completion is not work success; work_succeeded is true only when the resolution accepted the work."}, func(_ context.Context, _ *mcp.CallToolRequest, in struct {
		ProtocolID string `json:"protocol_id"`
		Call       string `json:"call,omitempty"`
	}) (*mcp.CallToolResult, any, error) {
		p, sess, err := agreementSession(get, getSess)
		if err != nil {
			return nil, nil, err
		}
		view, work, err := sess.View(in.ProtocolID)
		if err != nil {
			return nil, nil, err
		}
		conv, _ := sess.PeerConvergence(in.ProtocolID)
		out := map[string]any{"view": view, "work_succeeded": work, "peer_convergence": conv}
		if in.Call != "" {
			peer, _, err := p.AcceptedPeer(in.Call)
			if err != nil {
				return nil, nil, err
			}
			self := p.Config.Credential.Owner.ID()
			bundle, err := sess.ExportBundle(in.ProtocolID)
			if err != nil {
				if !errors.Is(err, nex.ErrProtocolV3Evidence) {
					return nil, nil, err
				}
				if _, ok := conv[peer.ID()]; !ok || view.ProtocolID != in.ProtocolID {
					return nil, nil, errors.New("agreement does not match call participants")
				}
				out["self_id"], out["peer_id"] = self, peer.ID()
				return nil, out, nil
			}
			var haveSelf, havePeer bool
			for _, party := range bundle.Spec.Participants {
				haveSelf = haveSelf || party.ID() == self
				havePeer = havePeer || party.ID() == peer.ID()
			}
			if !haveSelf || !havePeer || bundle.Spec.ProtocolID != in.ProtocolID {
				return nil, nil, errors.New("agreement does not match call participants")
			}
			out["spec"], out["self_id"], out["peer_id"] = bundle.Spec, self, peer.ID()
		}
		return nil, out, nil
	})
	mcp.AddTool(server, &mcp.Tool{Name: "agreement_reconcile", Description: "Resend the original signed Nexum bytes after unknown, crash, or for a third-party witness joining an agreement. Does not call Prepare and does not replay say. Peer delivery requires an answered call. Omit request to reconcile both unresolved local items and un-converged remote peer envelopes."}, func(ctx context.Context, _ *mcp.CallToolRequest, in struct {
		Call    string `json:"call,omitempty"`
		Request string `json:"request,omitempty"`
	}) (*mcp.CallToolResult, any, error) {
		p, sess, err := agreementSession(get, getSess)
		if err != nil {
			return agreementFailed(in.Call, err)
		}
		if in.Request == "" {
			due, err := sess.Due()
			if err != nil {
				return agreementFailed(in.Call, err)
			}
			var sent []agreementToolResult
			for _, item := range due {
				resp, raw, err := sess.Reconcile(item.Item.OperationID, false)
				one := agreementToolResult{Agreement: resp, Phase: resp.Phase}
				fillAgreementView(sess, item.Item.AgreementID, &one)
				if err != nil {
					if one.Agreement.Error == "" {
						one.Agreement.Error = err.Error()
					}
					sent = append(sent, one)
					continue
				}
				if in.Call != "" && len(raw) > 0 {
					env, sendErr := sendAgreement(ctx, p, in.Call, raw)
					one.Delivery = &env
					if sendErr != nil {
						if one.Agreement.Error == "" {
							one.Agreement.Error = sendErr.Error()
						}
						sent = append(sent, one)
						continue
					}
				}
				fillAgreementView(sess, item.Item.AgreementID, &one)
				sent = append(sent, one)
			}
			// Also deliver any locally resolved open/apply envelopes that the connected peer
			// on in.Call has not yet cryptographically acknowledged (Gap 3 & Gap 6)!
			var peerSynced int
			if in.Call != "" {
				peer, _, perr := p.AcceptedPeer(in.Call)
				if perr != nil {
					return agreementFailed(in.Call, perr)
				}
				pendingEnvs, perr := sess.PendingPeerEnvelopes(peer.ID(), "")
				if perr != nil {
					return agreementFailed(in.Call, perr)
				}
				for _, raw := range pendingEnvs {
					env, sendErr := sendAgreement(ctx, p, in.Call, raw)
					if sendErr != nil {
						return &mcp.CallToolResult{IsError: true}, map[string]any{"reconciled": sent, "peer_envelopes_sent": peerSynced, "delivery": env, "error": sendErr.Error()}, nil
					}
					peerSynced++
				}
			}
			return nil, map[string]any{"reconciled": sent, "peer_envelopes_sent": peerSynced}, nil
		}

		resp, raw, err := sess.Reconcile(in.Request, true)
		out := agreementToolResult{Agreement: resp, Phase: resp.Phase}
		fillAgreementView(sess, resp.AgreementID, &out)
		if err != nil {
			if in.Call != "" && errors.Is(err, adapter.ErrNotFound) {
				if peer, _, perr := p.AcceptedPeer(in.Call); perr == nil {
					if pendingEnvs, perr := sess.PendingPeerEnvelopes(peer.ID(), in.Request); perr == nil && len(pendingEnvs) > 0 {
						var lastEnv delivery.Envelope
						for _, envBytes := range pendingEnvs {
							var sendErr error
							lastEnv, sendErr = sendAgreement(ctx, p, in.Call, envBytes)
							if sendErr != nil {
								out.Delivery = &lastEnv
								return agreementErrorResult(out, sendErr)
							}
						}
						out.Delivery = &lastEnv
						out.PeerEnvelopesSent = len(pendingEnvs)
						return nil, out, nil
					}
				}
			}
			return agreementErrorResult(out, err)
		}
		if in.Call == "" {
			return agreementResult(out)
		}
		peer, _, perr := p.AcceptedPeer(in.Call)
		if perr != nil {
			return agreementFailed(in.Call, perr)
		}
		// Ensure causal prerequisites (such as open) up to in.Request are sent first in exact stored bytes!
		pendingEnvs, _ := sess.PendingPeerEnvelopes(peer.ID(), in.Request)
		if len(pendingEnvs) > 0 {
			var lastEnv delivery.Envelope
			for _, envBytes := range pendingEnvs {
				var sendErr error
				lastEnv, sendErr = sendAgreement(ctx, p, in.Call, envBytes)
				if sendErr != nil {
					out.Delivery = &lastEnv
					return agreementErrorResult(out, sendErr)
				}
			}
			out.Delivery = &lastEnv
			out.PeerEnvelopesSent = len(pendingEnvs)
		} else {
			env, sendErr := sendAgreement(ctx, p, in.Call, raw)
			out.Delivery = &env
			if sendErr != nil {
				return agreementErrorResult(out, sendErr)
			}
			out.PeerEnvelopesSent = 1
		}
		fillAgreementView(sess, resp.AgreementID, &out)
		return agreementResult(out)
	})
	mcp.AddTool(server, &mcp.Tool{Name: "agreement_broadcast", Description: "Fan out all un-converged Protocol and Accord envelopes to multiple answered calls in parallel with independent per-peer E2EE circuit keys."}, func(ctx context.Context, _ *mcp.CallToolRequest, in struct {
		Calls          []string `json:"calls"`
		Request        string   `json:"request,omitempty"`
		AccordID       string   `json:"accord_id,omitempty"`
		MaxConcurrency int      `json:"max_concurrency,omitempty"`
	}) (*mcp.CallToolResult, any, error) {
		p, sess, err := agreementSession(get, getSess)
		if err != nil {
			return nil, nil, err
		}
		targets := make(map[string][][]byte, len(in.Calls))
		errorsByCall := make(map[string]string)
		for _, callID := range in.Calls {
			peer, _, perr := p.AcceptedPeer(callID)
			if perr != nil {
				errorsByCall[callID] = perr.Error()
				continue
			}
			var batch [][]byte
			if in.AccordID != "" {
				aEnvs, aerr := sess.PendingAccordEnvelopes(peer.ID(), in.AccordID)
				if aerr != nil {
					errorsByCall[callID] = aerr.Error()
					continue
				}
				batch = append(batch, aEnvs...)
				v3Envs, verr := sess.PendingV3Envelopes(peer.ID(), in.AccordID)
				if verr != nil {
					errorsByCall[callID] = verr.Error()
					continue
				}
				batch = append(batch, v3Envs...)
			} else {
				pEnvs, perr2 := sess.PendingPeerEnvelopes(peer.ID(), in.Request)
				if perr2 != nil {
					errorsByCall[callID] = perr2.Error()
					continue
				}
				batch = append(batch, pEnvs...)
				aEnvs, aerr2 := sess.PendingAccordEnvelopes(peer.ID(), "")
				if aerr2 != nil {
					errorsByCall[callID] = aerr2.Error()
					continue
				}
				batch = append(batch, aEnvs...)
				if in.Request == "" {
					v3Envs, verr2 := sess.PendingV3Envelopes(peer.ID(), "")
					if verr2 != nil {
						errorsByCall[callID] = verr2.Error()
						continue
					}
					batch = append(batch, v3Envs...)
				}
			}
			targets[callID] = batch
		}
		results := p.BroadcastData(ctx, targets, in.MaxConcurrency)
		for cid, errText := range errorsByCall {
			results[cid] = handset.BroadcastResult{Call: cid, Error: errText}
		}
		return nil, map[string]any{"results": results}, nil
	})
	accordOpenSchema := v3ToolSchema([]string{"call", "spec"}, map[string]map[string]any{
		"call": {"type": "string"},
		"spec": {"type": "object", "additionalProperties": true},
	})
	mcp.AddTool(server, &mcp.Tool{Name: "accord_open", InputSchema: accordOpenSchema, Description: "Create a native V3 PublicAccordV3 in the endpoint session and transmit the comlink-agreement-v3 envelope over an answered call (transparently chunked if > 60 KiB)."}, func(ctx context.Context, _ *mcp.CallToolRequest, in struct {
		Call string                 `json:"call"`
		Spec nex.PublicAccordV3Spec `json:"spec"`
	}) (*mcp.CallToolResult, any, error) {
		p, sess, _, _, err := agreementCall(get, getSess, in.Call)
		if err != nil {
			return agreementFailed(in.Call, err)
		}
		view, raw, err := sess.OpenAccord(in.Spec)
		if err != nil {
			return agreementFailed(in.Call, err)
		}
		env, err := sendAgreement(ctx, p, in.Call, raw)
		_, conv, _ := sess.ViewAccord(view.Spec.AccordID)
		res := map[string]any{"view": view, "delivery": env, "peer_convergence": conv}
		if err != nil {
			res["error"] = err.Error()
			return &mcp.CallToolResult{IsError: true}, res, nil
		}
		return nil, res, nil
	})
	accordApplySchema := v3ToolSchema([]string{"call", "accord_id", "action"}, map[string]map[string]any{
		"call":         {"type": "string"},
		"accord_id":    {"type": "string"},
		"action":       {"type": "string"},
		"revision":     {"type": "integer", "minimum": 0},
		"choices":      {"type": []string{"object", "null"}, "additionalProperties": true},
		"option_id":    {"type": "string"},
		"reason_hash":  {"type": "string"},
		"evidence_ids": {"type": []string{"array", "null"}, "items": map[string]any{"type": "string"}},
		"timestamp":    {"type": "integer"},
	})
	mcp.AddTool(server, &mcp.Tool{Name: "accord_apply", InputSchema: accordApplySchema, Description: "Apply a native V3 PublicAccordV3 transition (ballot, veto, resolve, or expire) locally and transmit the comlink-agreement-v3 envelope over an answered call."}, func(ctx context.Context, _ *mcp.CallToolRequest, in struct {
		Call        string                        `json:"call"`
		AccordID    string                        `json:"accord_id"`
		Action      string                        `json:"action"`
		Revision    uint64                        `json:"revision,omitempty"`
		Choices     map[string]nex.BallotPosition `json:"choices,omitempty"`
		OptionID    string                        `json:"option_id,omitempty"`
		ReasonHash  string                        `json:"reason_hash,omitempty"`
		EvidenceIDs []string                      `json:"evidence_ids,omitempty"`
		Timestamp   int64                         `json:"timestamp,omitempty"`
	}) (*mcp.CallToolResult, any, error) {
		p, sess, _, _, err := agreementCall(get, getSess, in.Call)
		if err != nil {
			return agreementFailed(in.Call, err)
		}
		var (
			view any
			raw  []byte
		)
		switch in.Action {
		case "ballot", "vote":
			view, raw, err = sess.CastPublicBallot(in.AccordID, in.Revision, in.Choices, in.ReasonHash, in.Timestamp)
		case "veto":
			view, raw, err = sess.VetoPublicOption(in.AccordID, in.OptionID, in.ReasonHash, in.EvidenceIDs, in.Timestamp)
		case "resolve":
			view, raw, err = sess.ResolvePublicAccord(in.AccordID, in.ReasonHash, in.Timestamp)
		case "expire":
			view, raw, err = sess.ExpirePublicAccord(in.AccordID, in.ReasonHash, in.Timestamp)
		default:
			err = errors.New("accord_apply: unsupported action (want ballot, veto, resolve, or expire)")
		}
		if err != nil {
			return agreementFailed(in.Call, err)
		}
		env, err := sendAgreement(ctx, p, in.Call, raw)
		_, conv, _ := sess.ViewAccord(in.AccordID)
		res := map[string]any{"view": view, "delivery": env, "peer_convergence": conv}
		if err != nil {
			res["error"] = err.Error()
			return &mcp.CallToolResult{IsError: true}, res, nil
		}
		return nil, res, nil
	})
	mcp.AddTool(server, &mcp.Tool{Name: "accord_view", Description: "Read local AccordV3DerivedIndex and per-peer cryptographic convergence status for an Accord."}, func(_ context.Context, _ *mcp.CallToolRequest, in struct {
		AccordID string `json:"accord_id"`
	}) (*mcp.CallToolResult, any, error) {
		_, sess, err := agreementSession(get, getSess)
		if err != nil {
			return nil, nil, err
		}
		view, conv, err := sess.ViewAccord(in.AccordID)
		if err != nil {
			return nil, nil, err
		}
		return nil, map[string]any{"view": view, "peer_convergence": conv}, nil
	})
	mcp.AddTool(server, &mcp.Tool{Name: "handoff_verify", Description: "Check a locally stored signed V3 handoff against independent task and result pins. Reads only this handset. This does not prove freshness, delivery on a particular call, or authorization for further work."}, func(_ context.Context, _ *mcp.CallToolRequest, in struct {
		ExpectedGoalID     string `json:"expected_goal_id,omitempty"`
		ExpectedTaskID     string `json:"expected_task_id"`
		ExpectedResultHash string `json:"expected_result_hash"`
		ExpectedAuthority  string `json:"expected_authority,omitempty"`
		ExpectedSpecDigest string `json:"expected_spec_digest,omitempty"`
		MinGeneration      uint64 `json:"min_generation,omitempty"`
		RequireCausalSoD   bool   `json:"require_causal_sod,omitempty"`
	}) (*mcp.CallToolResult, any, error) {
		_, sess, err := agreementSession(get, getSess)
		if err != nil {
			return nil, nil, err
		}
		for _, pin := range []string{in.ExpectedTaskID, in.ExpectedResultHash} {
			if len(pin) != 64 || strings.ToLower(pin) != pin {
				return nil, nil, errors.New("invalid handoff pin")
			}
			if _, err := hex.DecodeString(pin); err != nil {
				return nil, nil, errors.New("invalid handoff pin")
			}
		}
		h, err := sess.GetHandoff(in.ExpectedTaskID)
		if err != nil {
			return nil, nil, errors.New("handoff unavailable")
		}
		res, _, err := nex.VerifyTaskHandoffV3(h, nex.TaskHandoffV3Pins{
			ExpectedGoalID:     in.ExpectedGoalID,
			ExpectedTaskID:     in.ExpectedTaskID,
			ExpectedResultHash: in.ExpectedResultHash,
			ExpectedAuthority:  in.ExpectedAuthority,
			ExpectedSpecDigest: in.ExpectedSpecDigest,
			MinGeneration:      in.MinGeneration,
			SoDContext:         nex.TrustedSoDContextV3{RequireCausalSoD: in.RequireCausalSoD},
		})
		if err != nil {
			return nil, nil, errors.New("handoff verification failed")
		}
		return nil, map[string]any{"task_id": res.Lease.TaskID, "result_hash": nex.Hash(res), "outcome": res.Outcome, "head": res.Head}, nil
	})
	// Go encodes the signature and participant keys as base64 strings. The
	// inferred schema expects arrays for byte slices. Decode into the typed
	// handoff below and let VerifyTaskHandoffV3 validate the nested proof.
	handoffSchema := v3ToolSchema([]string{"call", "handoff", "expected_task_id", "expected_result_hash"}, map[string]map[string]any{
		"call": {"type": "string"}, "handoff": {"type": "object", "additionalProperties": true},
		"expected_goal_id": {"type": "string"}, "expected_task_id": {"type": "string"},
		"expected_result_hash": {"type": "string"}, "expected_authority": {"type": "string"},
		"expected_spec_digest": {"type": "string"}, "min_generation": {"type": "integer", "minimum": 0},
		"require_causal_sod": {"type": "boolean"},
	})
	mcp.AddTool(server, &mcp.Tool{Name: "handoff_send", InputSchema: handoffSchema, Description: "Verify an offline Nexum TaskHandoffV3 against expected task and result pins, persist it locally, and send it via a comlink-agreement-v3 handoff envelope over an answered call (transparently chunked if > 60 KiB)."}, func(ctx context.Context, _ *mcp.CallToolRequest, in struct {
		Call               string            `json:"call"`
		Handoff            nex.TaskHandoffV3 `json:"handoff"`
		ExpectedGoalID     string            `json:"expected_goal_id,omitempty"`
		ExpectedTaskID     string            `json:"expected_task_id"`
		ExpectedResultHash string            `json:"expected_result_hash"`
		ExpectedAuthority  string            `json:"expected_authority,omitempty"`
		ExpectedSpecDigest string            `json:"expected_spec_digest,omitempty"`
		MinGeneration      uint64            `json:"min_generation,omitempty"`
		RequireCausalSoD   bool              `json:"require_causal_sod,omitempty"`
	}) (*mcp.CallToolResult, any, error) {
		p, sess, _, _, err := agreementCall(get, getSess, in.Call)
		if err != nil {
			return agreementFailed(in.Call, err)
		}
		resObj, raw, err := sess.PrepareHandoff(in.Handoff, nex.TaskHandoffV3Pins{
			ExpectedGoalID:     in.ExpectedGoalID,
			ExpectedTaskID:     in.ExpectedTaskID,
			ExpectedResultHash: in.ExpectedResultHash,
			ExpectedAuthority:  in.ExpectedAuthority,
			ExpectedSpecDigest: in.ExpectedSpecDigest,
			MinGeneration:      in.MinGeneration,
			SoDContext:         nex.TrustedSoDContextV3{RequireCausalSoD: in.RequireCausalSoD},
		})
		if err != nil {
			return agreementFailed(in.Call, err)
		}
		env, err := sendAgreement(ctx, p, in.Call, raw)
		out := map[string]any{"result": resObj, "delivery": env}
		if err != nil {
			out["error"] = err.Error()
			return &mcp.CallToolResult{IsError: true}, out, nil
		}
		return nil, out, nil
	})
	addV3AgreementTools(server, get, getSess)
}

func v3ToolSchema(req []string, props map[string]map[string]any) json.RawMessage {
	obj := map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"properties":           props,
	}
	if len(req) > 0 {
		obj["required"] = req
	}
	raw, _ := json.Marshal(obj)
	return raw
}

func addV3AgreementTools(server *mcp.Server, get func() (*handset.Phone, error), getSess func() *session.Session) {
	sendIfCall := func(ctx context.Context, p *handset.Phone, call string, raw []byte, out map[string]any) (*mcp.CallToolResult, any, error) {
		if call == "" {
			return nil, out, nil
		}
		env, err := sendAgreement(ctx, p, call, raw)
		out["delivery"] = env
		if err != nil {
			out["error"] = err.Error()
			return &mcp.CallToolResult{IsError: true}, out, nil
		}
		return nil, out, nil
	}
	v3Err := func(call string, err error) (*mcp.CallToolResult, any, error) {
		out := map[string]any{"error": err.Error()}
		if call != "" {
			env := delivery.Local(delivery.NotSubmitted, call, 0, err)
			out["delivery"] = env
		}
		return &mcp.CallToolResult{IsError: true}, out, nil
	}
	objProp := func() map[string]any { return map[string]any{"type": "object", "additionalProperties": true} }
	nullableObjProp := func() map[string]any {
		return map[string]any{"type": []string{"object", "null"}, "additionalProperties": true}
	}

	mcp.AddTool(server, &mcp.Tool{Name: "twophase_open", InputSchema: v3ToolSchema([]string{"spec"}, map[string]map[string]any{
		"call": {"type": "string"},
		"spec": objProp(),
	}), Description: "Open a Nexum v3 TwoPhaseSealedAccord (supporting Phase-1 dynamic proposals, FreezeOptionsCommitment, NXOR01 CDS94 ballots, and single-key or Threshold Paillier tallies) and optionally send over an answered call."}, func(ctx context.Context, _ *mcp.CallToolRequest, in struct {
		Call string                       `json:"call,omitempty"`
		Spec nex.TwoPhaseSealedAccordSpec `json:"spec"`
	}) (*mcp.CallToolResult, any, error) {
		var p *handset.Phone
		var sess *session.Session
		var err error
		if in.Call != "" {
			p, sess, _, _, err = agreementCall(get, getSess, in.Call)
		} else {
			p, sess, err = agreementSession(get, getSess)
		}
		if err != nil {
			return v3Err(in.Call, err)
		}
		view, raw, err := sess.OpenTwoPhaseAccord(in.Spec)
		if err != nil {
			return v3Err(in.Call, err)
		}
		return sendIfCall(ctx, p, in.Call, raw, map[string]any{"view": view, "peer_convergence": view.Peers})
	})

	mcp.AddTool(server, &mcp.Tool{Name: "twophase_propose", InputSchema: v3ToolSchema([]string{"accord_id", "option"}, map[string]map[string]any{
		"call":        {"type": "string"},
		"accord_id":   {"type": "string"},
		"option":      objProp(),
		"proposed_at": {"type": "integer"},
	}), Description: "Submit and sign a Phase-1 candidate option proposal on a TwoPhaseSealedAccord via comlink-agreement-v3."}, func(ctx context.Context, _ *mcp.CallToolRequest, in struct {
		Call       string           `json:"call,omitempty"`
		AccordID   string           `json:"accord_id"`
		Option     nex.AccordOption `json:"option"`
		ProposedAt int64            `json:"proposed_at,omitempty"`
	}) (*mcp.CallToolResult, any, error) {
		var p *handset.Phone
		var sess *session.Session
		var err error
		if in.Call != "" {
			p, sess, _, _, err = agreementCall(get, getSess, in.Call)
		} else {
			p, sess, err = agreementSession(get, getSess)
		}
		if err != nil {
			return v3Err(in.Call, err)
		}
		view, raw, err := sess.ProposeTwoPhaseOption(in.AccordID, in.Option, in.ProposedAt)
		if err != nil {
			return v3Err(in.Call, err)
		}
		return sendIfCall(ctx, p, in.Call, raw, map[string]any{"view": view, "peer_convergence": view.Peers})
	})

	mcp.AddTool(server, &mcp.Tool{Name: "twophase_attest", InputSchema: v3ToolSchema([]string{"accord_id", "payload", "height"}, map[string]map[string]any{
		"call":      {"type": "string"},
		"accord_id": {"type": "string"},
		"payload":   objProp(),
		"height":    {"type": "integer", "minimum": 1},
	}), Description: "Replay and sign an upstream TaskHandoffV3 or ProtocolV3EvidenceBundle EvidenceSlot attestation for a TwoPhaseSealedAccord."}, func(ctx context.Context, _ *mcp.CallToolRequest, in struct {
		Call     string            `json:"call,omitempty"`
		AccordID string            `json:"accord_id"`
		Payload  nex.AttestPayload `json:"payload"`
		Height   uint64            `json:"height"`
	}) (*mcp.CallToolResult, any, error) {
		var p *handset.Phone
		var sess *session.Session
		var err error
		if in.Call != "" {
			p, sess, _, _, err = agreementCall(get, getSess, in.Call)
		} else {
			p, sess, err = agreementSession(get, getSess)
		}
		if err != nil {
			return v3Err(in.Call, err)
		}
		view, raw, err := sess.AttestTwoPhaseEvidence(in.AccordID, in.Payload, in.Height)
		if err != nil {
			return v3Err(in.Call, err)
		}
		return sendIfCall(ctx, p, in.Call, raw, map[string]any{"view": view, "peer_convergence": view.Peers})
	})

	mcp.AddTool(server, &mcp.Tool{Name: "twophase_freeze", InputSchema: v3ToolSchema([]string{"accord_id"}, map[string]map[string]any{
		"call":             {"type": "string"},
		"accord_id":        {"type": "string"},
		"freeze_timestamp": {"type": "integer"},
	}), Description: "Atomically freeze Phase-1 options with FreezeOptionsCommitment and transition the TwoPhaseSealedAccord to Phase-2 sealed voting."}, func(ctx context.Context, _ *mcp.CallToolRequest, in struct {
		Call            string `json:"call,omitempty"`
		AccordID        string `json:"accord_id"`
		FreezeTimestamp int64  `json:"freeze_timestamp,omitempty"`
	}) (*mcp.CallToolResult, any, error) {
		var p *handset.Phone
		var sess *session.Session
		var err error
		if in.Call != "" {
			p, sess, _, _, err = agreementCall(get, getSess, in.Call)
		} else {
			p, sess, err = agreementSession(get, getSess)
		}
		if err != nil {
			return v3Err(in.Call, err)
		}
		view, raw, err := sess.FreezeTwoPhaseProposals(in.AccordID, in.FreezeTimestamp)
		if err != nil {
			return v3Err(in.Call, err)
		}
		return sendIfCall(ctx, p, in.Call, raw, map[string]any{"view": view, "peer_convergence": view.Peers})
	})

	mcp.AddTool(server, &mcp.Tool{Name: "twophase_vote", InputSchema: v3ToolSchema([]string{"accord_id", "choices", "rationale_hash"}, map[string]map[string]any{
		"call":           {"type": "string"},
		"accord_id":      {"type": "string"},
		"choices":        objProp(),
		"rationale_hash": {"type": "string"},
		"cast_at":        {"type": "integer"},
	}), Description: "Encrypt and cast a binary NXOR01 CDS94 sealed ballot bound to FreezeOptionsCommitment via comlink-agreement-v3."}, func(ctx context.Context, _ *mcp.CallToolRequest, in struct {
		Call          string                        `json:"call,omitempty"`
		AccordID      string                        `json:"accord_id"`
		Choices       map[string]nex.BallotPosition `json:"choices"`
		RationaleHash string                        `json:"rationale_hash"`
		CastAt        int64                         `json:"cast_at,omitempty"`
	}) (*mcp.CallToolResult, any, error) {
		var p *handset.Phone
		var sess *session.Session
		var err error
		if in.Call != "" {
			p, sess, _, _, err = agreementCall(get, getSess, in.Call)
		} else {
			p, sess, err = agreementSession(get, getSess)
		}
		if err != nil {
			return v3Err(in.Call, err)
		}
		view, raw, err := sess.VoteTwoPhaseSealed(in.AccordID, in.Choices, in.RationaleHash, in.CastAt)
		if err != nil {
			return v3Err(in.Call, err)
		}
		return sendIfCall(ctx, p, in.Call, raw, map[string]any{"view": view, "peer_convergence": view.Peers})
	})

	mcp.AddTool(server, &mcp.Tool{Name: "twophase_threshold_partial", InputSchema: v3ToolSchema([]string{"accord_id"}, map[string]map[string]any{
		"call":             {"type": "string"},
		"accord_id":        {"type": "string"},
		"prepare_snapshot": {"type": "boolean"},
		"snapshot":         nullableObjProp(),
		"partial":          nullableObjProp(),
	}), Description: "Prepare a homomorphic ThresholdSnapshot or verify & submit an authority's Chaum-Pedersen TwoPhaseThresholdPartialDecryption share over comlink-agreement-v3."}, func(ctx context.Context, _ *mcp.CallToolRequest, in struct {
		Call            string                                  `json:"call,omitempty"`
		AccordID        string                                  `json:"accord_id"`
		PrepareSnapshot bool                                    `json:"prepare_snapshot,omitempty"`
		Snapshot        *nex.TwoPhaseThresholdSnapshot          `json:"snapshot,omitempty"`
		Partial         *nex.TwoPhaseThresholdPartialDecryption `json:"partial,omitempty"`
	}) (*mcp.CallToolResult, any, error) {
		var p *handset.Phone
		var sess *session.Session
		var err error
		if in.Call != "" {
			p, sess, _, _, err = agreementCall(get, getSess, in.Call)
		} else {
			p, sess, err = agreementSession(get, getSess)
		}
		if err != nil {
			return v3Err(in.Call, err)
		}
		if in.PrepareSnapshot && in.Partial == nil {
			snap, raw, err := sess.PrepareTwoPhaseThresholdSnapshot(in.AccordID)
			if err != nil {
				return v3Err(in.Call, err)
			}
			return sendIfCall(ctx, p, in.Call, raw, map[string]any{"snapshot": snap})
		}
		if in.Partial == nil {
			return v3Err(in.Call, errors.New("partial or prepare_snapshot=true required"))
		}
		var snap nex.TwoPhaseThresholdSnapshot
		if in.Snapshot != nil {
			snap = *in.Snapshot
		} else {
			v, verr := sess.ViewTwoPhaseAccord(in.AccordID)
			if verr != nil {
				return v3Err(in.Call, verr)
			}
			if v.State.ThresholdSnapshot == nil {
				return v3Err(in.Call, errors.New("threshold snapshot unavailable; pass snapshot or prepare_snapshot=true first"))
			}
			snap = *v.State.ThresholdSnapshot
		}
		view, raw, err := sess.SubmitTwoPhaseThresholdPartial(in.AccordID, snap, *in.Partial)
		if err != nil {
			return v3Err(in.Call, err)
		}
		return sendIfCall(ctx, p, in.Call, raw, map[string]any{"view": view, "peer_convergence": view.Peers})
	})

	mcp.AddTool(server, &mcp.Tool{Name: "twophase_tally", InputSchema: v3ToolSchema([]string{"accord_id"}, map[string]map[string]any{
		"call":                {"type": "string"},
		"accord_id":           {"type": "string"},
		"tally_private_state": nullableObjProp(),
		"threshold":           {"type": "boolean"},
		"tallied_at":          {"type": "integer"},
	}), Description: "Finalize either a single-authority GMR tally or a >=t Lagrange threshold tally on a frozen TwoPhaseSealedAccord and send the offline-verifiable bundle."}, func(ctx context.Context, _ *mcp.CallToolRequest, in struct {
		Call              string                       `json:"call,omitempty"`
		AccordID          string                       `json:"accord_id"`
		TallyPrivateState *nex.SealedTallyPrivateState `json:"tally_private_state,omitempty"`
		Threshold         bool                         `json:"threshold,omitempty"`
		TalliedAt         int64                        `json:"tallied_at,omitempty"`
	}) (*mcp.CallToolResult, any, error) {
		var p *handset.Phone
		var sess *session.Session
		var err error
		if in.Call != "" {
			p, sess, _, _, err = agreementCall(get, getSess, in.Call)
		} else {
			p, sess, err = agreementSession(get, getSess)
		}
		if err != nil {
			return v3Err(in.Call, err)
		}
		if in.Threshold {
			tb, view, raw, err := sess.FinalizeTwoPhaseThresholdTally(in.AccordID, in.TalliedAt)
			if err != nil {
				return v3Err(in.Call, err)
			}
			return sendIfCall(ctx, p, in.Call, raw, map[string]any{"view": view, "threshold_bundle": tb, "peer_convergence": view.Peers})
		}
		var tallyKey *nex.SealedTallyKey
		if in.TallyPrivateState != nil {
			tallyKey, err = nex.RestoreSealedTallyKey(*in.TallyPrivateState)
			if err != nil {
				return v3Err(in.Call, err)
			}
		}
		view, raw, err := sess.TallyTwoPhaseAccord(in.AccordID, tallyKey, in.TalliedAt)
		if err != nil {
			return v3Err(in.Call, err)
		}
		return sendIfCall(ctx, p, in.Call, raw, map[string]any{"view": view, "peer_convergence": view.Peers})
	})

	mcp.AddTool(server, &mcp.Tool{Name: "twophase_view", InputSchema: v3ToolSchema([]string{"accord_id"}, map[string]map[string]any{
		"accord_id": {"type": "string"},
	}), Description: "Read local TwoPhaseAccordView, phase, ballots, threshold partials, winner/deadlock, and per-peer convergence status."}, func(_ context.Context, _ *mcp.CallToolRequest, in struct {
		AccordID string `json:"accord_id"`
	}) (*mcp.CallToolResult, any, error) {
		_, sess, err := agreementSession(get, getSess)
		if err != nil {
			return nil, nil, err
		}
		view, err := sess.ViewTwoPhaseAccord(in.AccordID)
		if err != nil {
			return nil, nil, err
		}
		return nil, map[string]any{"view": view, "peer_convergence": view.Peers}, nil
	})

	mcp.AddTool(server, &mcp.Tool{Name: "causal_sod_verify", InputSchema: v3ToolSchema([]string{"bundle"}, map[string]map[string]any{
		"call":         {"type": "string"},
		"proof_id":     {"type": "string"},
		"bundle":       objProp(),
		"participants": {"type": []string{"array", "null"}, "items": objProp()},
	}), Description: "Run Nexum v3 CausalSoDProofBundle offline verification fail-closed, persist the verified proof, and optionally transmit via comlink-agreement-v3."}, func(ctx context.Context, _ *mcp.CallToolRequest, in struct {
		Call         string                   `json:"call,omitempty"`
		ProofID      string                   `json:"proof_id,omitempty"`
		Bundle       nex.CausalSoDProofBundle `json:"bundle"`
		Participants []nex.Public             `json:"participants,omitempty"`
	}) (*mcp.CallToolResult, any, error) {
		var p *handset.Phone
		var sess *session.Session
		var err error
		participants := in.Participants
		if in.Call != "" {
			var peer nex.Public
			p, sess, peer, _, err = agreementCall(get, getSess, in.Call)
			if err == nil && len(participants) == 0 {
				participants = []nex.Public{sess.Self(), peer}
			}
		} else {
			p, sess, err = agreementSession(get, getSess)
		}
		if err != nil {
			return v3Err(in.Call, err)
		}
		rec, raw, err := sess.VerifyAndStoreCausalSoD(in.ProofID, in.Bundle, participants)
		if err != nil {
			return v3Err(in.Call, err)
		}
		return sendIfCall(ctx, p, in.Call, raw, map[string]any{"verified": true, "record": rec})
	})

	mcp.AddTool(server, &mcp.Tool{Name: "streaming_report_verify", InputSchema: v3ToolSchema([]string{"worker_pub", "report"}, map[string]map[string]any{
		"call":         {"type": "string"},
		"worker_pub":   objProp(),
		"report":       objProp(),
		"participants": {"type": []string{"array", "null"}, "items": objProp()},
	}), Description: "Run strict Nexum v3 StreamingWorkReport (SealSigned) verification fail-closed, persist locally, and optionally transmit via comlink-agreement-v3."}, func(ctx context.Context, _ *mcp.CallToolRequest, in struct {
		Call         string                  `json:"call,omitempty"`
		WorkerPub    nex.Public              `json:"worker_pub"`
		Report       nex.StreamingWorkReport `json:"report"`
		Participants []nex.Public            `json:"participants,omitempty"`
	}) (*mcp.CallToolResult, any, error) {
		var p *handset.Phone
		var sess *session.Session
		var err error
		participants := in.Participants
		if in.Call != "" {
			var peer nex.Public
			p, sess, peer, _, err = agreementCall(get, getSess, in.Call)
			if err == nil && len(participants) == 0 {
				participants = []nex.Public{sess.Self(), peer}
			}
		} else {
			p, sess, err = agreementSession(get, getSess)
		}
		if err != nil {
			return v3Err(in.Call, err)
		}
		rec, raw, err := sess.VerifyAndStoreStreamingReport(in.WorkerPub, in.Report, participants)
		if err != nil {
			return v3Err(in.Call, err)
		}
		return sendIfCall(ctx, p, in.Call, raw, map[string]any{"verified": true, "record": rec})
	})
}

func fillAgreementView(sess *session.Session, protocolID string, out *agreementToolResult) {
	if protocolID == "" {
		return
	}
	if view, work, err := sess.View(protocolID); err == nil {
		out.Phase = view.ProtocolPhase
		out.WorkSucceeded = work
	}
	if conv, err := sess.PeerConvergence(protocolID); err == nil {
		out.PeerConvergence = conv
	}
}

func agreementSession(get func() (*handset.Phone, error), getSess func() *session.Session) (*handset.Phone, *session.Session, error) {
	p, err := get()
	if err != nil {
		return nil, nil, err
	}
	var sess *session.Session
	if getSess != nil {
		sess = getSess()
	}
	if sess == nil {
		return nil, nil, errPersistentProfileRequired
	}
	return p, sess, nil
}

func agreementCall(get func() (*handset.Phone, error), getSess func() *session.Session, call string) (*handset.Phone, *session.Session, nex.Public, string, error) {
	p, sess, err := agreementSession(get, getSess)
	if err != nil {
		return nil, nil, nex.Public{}, "", err
	}
	peer, dest, err := p.AcceptedPeer(call)
	if err != nil {
		return nil, nil, nex.Public{}, "", err
	}
	return p, sess, peer, dest, nil
}

func sendAgreement(ctx context.Context, p *handset.Phone, call string, raw []byte) (delivery.Envelope, error) {
	return p.SendData(ctx, call, raw)
}

func agreementFailed(call string, err error) (*mcp.CallToolResult, any, error) {
	env := delivery.Local(delivery.NotSubmitted, call, 0, err)
	return &mcp.CallToolResult{IsError: true}, agreementToolResult{Delivery: &env}, nil
}

func agreementErrorResult(out agreementToolResult, err error) (*mcp.CallToolResult, any, error) {
	if err != nil && out.Agreement.Error == "" {
		out.Agreement.Error = err.Error()
	}
	return &mcp.CallToolResult{IsError: true}, out, nil
}

func agreementResult(out agreementToolResult) (*mcp.CallToolResult, any, error) {
	failed := out.Agreement.Kind == adapter.ResultRefused || out.Agreement.Kind == adapter.ResultConflict || out.Agreement.Kind == adapter.ResultUncertain
	if out.Delivery != nil && out.Delivery.Outcome != "" && out.Delivery.Outcome != delivery.SwitchAccepted {
		failed = true
	}
	if failed {
		return &mcp.CallToolResult{IsError: true}, out, nil
	}
	return nil, out, nil
}
