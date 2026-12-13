// Package agreement keeps a private Protocol store and adapter outbox beside a
// handset profile. Signed Nexum commands ride inside encrypted agree packets. Speech does not.
package agreement

import (
	"bytes"
	"encoding/json"
	"errors"

	"github.com/WillBeebe/nexum/v3/adapter"
	"github.com/WillBeebe/nexum/v3/nex"
)

const (
	magic         = "comlink-agreement-v1\n"
	magicV2       = "comlink-agreement-v2\n"
	magicV3       = "comlink-agreement-v3\n"
	version       = 1
	versionV2     = 2
	versionV3     = 3
	ackSignDomain = "comlink-agreement-ack/v1"
)

const (
	kindOpen                     = "open"
	kindApply                    = "apply"
	kindAck                      = "ack"
	kindHandoff                  = "handoff"
	kindAccordOpen               = "accord_open"
	kindAccordApply              = "accord_apply"
	kindTwoPhaseOpen             = "twophase_open"
	kindTwoPhasePropose          = "twophase_propose"
	kindTwoPhaseAttest           = "twophase_attest"
	kindTwoPhaseFreeze           = "twophase_freeze"
	kindTwoPhaseBallot           = "twophase_ballot"
	kindTwoPhaseTally            = "twophase_tally"
	kindTwoPhaseThresholdPartial = "twophase_threshold_partial"
	kindCausalSoD                = "causal_sod"
	kindStreamingReport          = "streaming_report"
)

// AckPayload is signed by the receiving endpoint after durably applying an open,
// apply, accord, handoff, or v3 envelope to its local store. It contains zero speech.
type AckPayload struct {
	ProtocolID  string `json:"protocol_id"`
	CommandHash string `json:"command_hash"`
	ReceiptHead string `json:"receipt_head"`
	Phase       string `json:"phase"`
}

// Envelope is the versioned object carried inside an encrypted agree packet.
// It binds an agreement/accord/task ID, command hash, and sender public key.
// Speech never uses this prefix.
type Envelope struct {
	Version                 int                                     `json:"version"`
	Kind                    string                                  `json:"kind"`
	ProtocolID              string                                  `json:"protocol_id"`
	Spec                    *nex.ProtocolSpec                       `json:"spec,omitempty"`
	Signed                  []byte                                  `json:"signed,omitempty"`
	Ack                     *AckPayload                             `json:"ack,omitempty"`
	AckSignature            []byte                                  `json:"ack_signature,omitempty"`
	Handoff                 *nex.TaskHandoff                        `json:"handoff,omitempty"`
	ExpectedTaskID          string                                  `json:"expected_task_id,omitempty"`
	ExpectedResultHash      string                                  `json:"expected_result_hash,omitempty"`
	AccordSpec              *nex.AccordSpec                         `json:"accord_spec,omitempty"`
	AccordCmd               *nex.AccordCommand                      `json:"accord_cmd,omitempty"`
	AccordSig               []byte                                  `json:"accord_sig,omitempty"`
	TwoPhaseSpec            *nex.TwoPhaseSealedAccordSpec           `json:"two_phase_spec,omitempty"`
	TwoPhaseProposal        *nex.SignedOptionProposal               `json:"two_phase_proposal,omitempty"`
	TwoPhaseAttest          *nex.TwoPhaseSignedAttest               `json:"two_phase_attest,omitempty"`
	TwoPhaseFreeze          *nex.FreezeOptionsCommitment            `json:"two_phase_freeze,omitempty"`
	TwoPhaseBallot          *nex.TwoPhaseSealedBallot               `json:"two_phase_ballot,omitempty"`
	TwoPhaseBundle          *nex.TwoPhaseSealedAccordBundle         `json:"two_phase_bundle,omitempty"`
	TwoPhaseThresholdBundle *nex.TwoPhaseThresholdAccordBundle      `json:"two_phase_threshold_bundle,omitempty"`
	TwoPhaseSnap            *nex.TwoPhaseThresholdSnapshot          `json:"two_phase_snap,omitempty"`
	TwoPhasePartial         *nex.TwoPhaseThresholdPartialDecryption `json:"two_phase_partial,omitempty"`
	CausalSoD               *nex.CausalSoDProofBundle               `json:"causal_sod,omitempty"`
	StreamingReport         *nex.StreamingWorkReport                `json:"streaming_report,omitempty"`
	WorkerPub               *nex.Public                             `json:"worker_pub,omitempty"`
	Sender                  nex.Public                              `json:"sender"`
	CommandHash             string                                  `json:"command_hash"`
}

func IsEnvelope(plain []byte) bool {
	return bytes.HasPrefix(plain, []byte(magic)) ||
		bytes.HasPrefix(plain, []byte(magicV2)) ||
		bytes.HasPrefix(plain, []byte(magicV3))
}

func encode(env Envelope) ([]byte, error) {
	prefix := magic
	env.Version = version
	switch env.Kind {
	case kindHandoff, kindAccordOpen, kindAccordApply:
		prefix = magicV2
		env.Version = versionV2
	case kindTwoPhaseOpen, kindTwoPhasePropose, kindTwoPhaseAttest, kindTwoPhaseFreeze,
		kindTwoPhaseBallot, kindTwoPhaseTally, kindTwoPhaseThresholdPartial,
		kindCausalSoD, kindStreamingReport:
		prefix = magicV3
		env.Version = versionV3
	}
	body, err := json.Marshal(env)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(prefix)+len(body))
	out = append(out, prefix...)
	out = append(out, body...)
	return out, nil
}

func (e Envelope) hasAnyV3Field() bool {
	return e.TwoPhaseSpec != nil || e.TwoPhaseProposal != nil || e.TwoPhaseAttest != nil ||
		e.TwoPhaseFreeze != nil || e.TwoPhaseBallot != nil || e.TwoPhaseBundle != nil ||
		e.TwoPhaseThresholdBundle != nil || e.TwoPhaseSnap != nil || e.TwoPhasePartial != nil ||
		e.CausalSoD != nil || e.StreamingReport != nil || e.WorkerPub != nil
}

func (e Envelope) hasAnyV1V2Field() bool {
	return e.Spec != nil || len(e.Signed) != 0 || e.Ack != nil || len(e.AckSignature) != 0 ||
		e.Handoff != nil || e.ExpectedTaskID != "" || e.ExpectedResultHash != "" ||
		e.AccordSpec != nil || e.AccordCmd != nil || len(e.AccordSig) != 0
}

func decode(plain []byte) (Envelope, error) {
	var body []byte
	var wantVersion int
	switch {
	case bytes.HasPrefix(plain, []byte(magic)):
		body = plain[len(magic):]
		wantVersion = version
	case bytes.HasPrefix(plain, []byte(magicV2)):
		body = plain[len(magicV2):]
		wantVersion = versionV2
	case bytes.HasPrefix(plain, []byte(magicV3)):
		body = plain[len(magicV3):]
		wantVersion = versionV3
	default:
		return Envelope{}, errNotEnvelope
	}
	var env Envelope
	if err := json.Unmarshal(body, &env); err != nil || env.Version != wantVersion {
		return Envelope{}, adapter.ErrForeign
	}
	if env.Sender.Validate() != nil || env.ProtocolID == "" || env.CommandHash == "" {
		return Envelope{}, adapter.ErrForeign
	}
	switch env.Kind {
	case kindOpen:
		if wantVersion != version || env.Spec == nil || len(env.Signed) != 0 || env.Ack != nil || env.Handoff != nil || env.AccordSpec != nil || env.AccordCmd != nil || env.hasAnyV3Field() {
			return Envelope{}, adapter.ErrForeign
		}
	case kindApply:
		if wantVersion != version || env.Spec != nil || len(env.Signed) == 0 || env.Ack != nil || env.Handoff != nil || env.AccordSpec != nil || env.AccordCmd != nil || env.hasAnyV3Field() {
			return Envelope{}, adapter.ErrForeign
		}
	case kindAck:
		if wantVersion != version || env.Spec != nil || len(env.Signed) != 0 || env.Ack == nil || len(env.AckSignature) == 0 ||
			env.Ack.ProtocolID != env.ProtocolID || env.Ack.CommandHash != env.CommandHash || env.Ack.ReceiptHead == "" || env.hasAnyV3Field() {
			return Envelope{}, adapter.ErrForeign
		}
		if err := nex.Verify(env.Sender, ackSignDomain, *env.Ack, env.AckSignature); err != nil {
			return Envelope{}, adapter.ErrForeign
		}
	case kindHandoff:
		if wantVersion != versionV2 || env.Handoff == nil || env.ExpectedTaskID == "" || env.ExpectedResultHash == "" ||
			env.Spec != nil || len(env.Signed) != 0 || env.Ack != nil || env.AccordSpec != nil || env.AccordCmd != nil || env.hasAnyV3Field() {
			return Envelope{}, adapter.ErrForeign
		}
	case kindAccordOpen:
		if wantVersion != versionV2 || env.AccordSpec == nil ||
			env.Spec != nil || len(env.Signed) != 0 || env.Ack != nil || env.Handoff != nil || env.AccordCmd != nil || env.hasAnyV3Field() {
			return Envelope{}, adapter.ErrForeign
		}
	case kindAccordApply:
		if wantVersion != versionV2 || env.AccordCmd == nil || len(env.AccordSig) == 0 ||
			env.Spec != nil || len(env.Signed) != 0 || env.Ack != nil || env.Handoff != nil || env.AccordSpec != nil || env.hasAnyV3Field() {
			return Envelope{}, adapter.ErrForeign
		}
	case kindTwoPhaseOpen:
		if wantVersion != versionV3 || env.hasAnyV1V2Field() || env.TwoPhaseSpec == nil || env.TwoPhaseSpec.AccordID != env.ProtocolID ||
			env.TwoPhaseProposal != nil || env.TwoPhaseAttest != nil || env.TwoPhaseFreeze != nil || env.TwoPhaseBallot != nil ||
			env.TwoPhaseBundle != nil || env.TwoPhaseThresholdBundle != nil || env.TwoPhaseSnap != nil || env.TwoPhasePartial != nil ||
			env.CausalSoD != nil || env.StreamingReport != nil || env.WorkerPub != nil {
			return Envelope{}, adapter.ErrForeign
		}
	case kindTwoPhasePropose:
		if wantVersion != versionV3 || env.hasAnyV1V2Field() || env.TwoPhaseProposal == nil || env.TwoPhaseProposal.AccordID != env.ProtocolID ||
			env.TwoPhaseSpec != nil || env.TwoPhaseAttest != nil || env.TwoPhaseFreeze != nil || env.TwoPhaseBallot != nil ||
			env.TwoPhaseBundle != nil || env.TwoPhaseThresholdBundle != nil || env.TwoPhaseSnap != nil || env.TwoPhasePartial != nil ||
			env.CausalSoD != nil || env.StreamingReport != nil || env.WorkerPub != nil {
			return Envelope{}, adapter.ErrForeign
		}
	case kindTwoPhaseAttest:
		if wantVersion != versionV3 || env.hasAnyV1V2Field() || env.TwoPhaseAttest == nil || env.TwoPhaseAttest.AccordID != env.ProtocolID ||
			env.TwoPhaseSpec != nil || env.TwoPhaseProposal != nil || env.TwoPhaseFreeze != nil || env.TwoPhaseBallot != nil ||
			env.TwoPhaseBundle != nil || env.TwoPhaseThresholdBundle != nil || env.TwoPhaseSnap != nil || env.TwoPhasePartial != nil ||
			env.CausalSoD != nil || env.StreamingReport != nil || env.WorkerPub != nil {
			return Envelope{}, adapter.ErrForeign
		}
	case kindTwoPhaseFreeze:
		if wantVersion != versionV3 || env.hasAnyV1V2Field() || env.TwoPhaseFreeze == nil || env.TwoPhaseFreeze.AccordID != env.ProtocolID ||
			env.TwoPhaseSpec != nil || env.TwoPhaseProposal != nil || env.TwoPhaseAttest != nil || env.TwoPhaseBallot != nil ||
			env.TwoPhaseBundle != nil || env.TwoPhaseThresholdBundle != nil || env.TwoPhaseSnap != nil || env.TwoPhasePartial != nil ||
			env.CausalSoD != nil || env.StreamingReport != nil || env.WorkerPub != nil {
			return Envelope{}, adapter.ErrForeign
		}
	case kindTwoPhaseBallot:
		if wantVersion != versionV3 || env.hasAnyV1V2Field() || env.TwoPhaseBallot == nil || env.TwoPhaseBallot.AccordID != env.ProtocolID ||
			env.TwoPhaseSpec != nil || env.TwoPhaseProposal != nil || env.TwoPhaseAttest != nil || env.TwoPhaseFreeze != nil ||
			env.TwoPhaseBundle != nil || env.TwoPhaseThresholdBundle != nil || env.TwoPhaseSnap != nil || env.TwoPhasePartial != nil ||
			env.CausalSoD != nil || env.StreamingReport != nil || env.WorkerPub != nil {
			return Envelope{}, adapter.ErrForeign
		}
	case kindTwoPhaseTally:
		if wantVersion != versionV3 || env.hasAnyV1V2Field() || (env.TwoPhaseBundle != nil) == (env.TwoPhaseThresholdBundle != nil) ||
			env.TwoPhaseSpec != nil || env.TwoPhaseProposal != nil || env.TwoPhaseAttest != nil || env.TwoPhaseFreeze != nil ||
			env.TwoPhaseBallot != nil || env.TwoPhaseSnap != nil || env.TwoPhasePartial != nil ||
			env.CausalSoD != nil || env.StreamingReport != nil || env.WorkerPub != nil {
			return Envelope{}, adapter.ErrForeign
		}
		if env.TwoPhaseBundle != nil && env.TwoPhaseBundle.Spec.AccordID != env.ProtocolID {
			return Envelope{}, adapter.ErrForeign
		}
		if env.TwoPhaseThresholdBundle != nil && env.TwoPhaseThresholdBundle.Accord.Spec.AccordID != env.ProtocolID {
			return Envelope{}, adapter.ErrForeign
		}
	case kindTwoPhaseThresholdPartial:
		if wantVersion != versionV3 || env.hasAnyV1V2Field() || env.TwoPhaseSnap == nil || env.TwoPhaseSnap.AccordID != env.ProtocolID ||
			env.TwoPhaseSpec != nil || env.TwoPhaseProposal != nil || env.TwoPhaseAttest != nil || env.TwoPhaseFreeze != nil ||
			env.TwoPhaseBallot != nil || env.TwoPhaseBundle != nil || env.TwoPhaseThresholdBundle != nil ||
			env.CausalSoD != nil || env.StreamingReport != nil || env.WorkerPub != nil {
			return Envelope{}, adapter.ErrForeign
		}
		if env.TwoPhasePartial != nil && (env.TwoPhasePartial.AccordID != env.ProtocolID || env.TwoPhasePartial.AggregateDigest != env.TwoPhaseSnap.AggregateDigest) {
			return Envelope{}, adapter.ErrForeign
		}
	case kindCausalSoD:
		if wantVersion != versionV3 || env.hasAnyV1V2Field() || env.CausalSoD == nil ||
			env.TwoPhaseSpec != nil || env.TwoPhaseProposal != nil || env.TwoPhaseAttest != nil || env.TwoPhaseFreeze != nil ||
			env.TwoPhaseBallot != nil || env.TwoPhaseBundle != nil || env.TwoPhaseThresholdBundle != nil ||
			env.TwoPhaseSnap != nil || env.TwoPhasePartial != nil || env.StreamingReport != nil || env.WorkerPub != nil {
			return Envelope{}, adapter.ErrForeign
		}
	case kindStreamingReport:
		if wantVersion != versionV3 || env.hasAnyV1V2Field() || env.StreamingReport == nil || env.WorkerPub == nil ||
			env.StreamingReport.TaskID != env.ProtocolID ||
			env.TwoPhaseSpec != nil || env.TwoPhaseProposal != nil || env.TwoPhaseAttest != nil || env.TwoPhaseFreeze != nil ||
			env.TwoPhaseBallot != nil || env.TwoPhaseBundle != nil || env.TwoPhaseThresholdBundle != nil ||
			env.TwoPhaseSnap != nil || env.TwoPhasePartial != nil || env.CausalSoD != nil {
			return Envelope{}, adapter.ErrForeign
		}
	default:
		return Envelope{}, adapter.ErrForeign
	}
	return env, nil
}

var errNotEnvelope = errors.New("agreement: not an agreement envelope")
