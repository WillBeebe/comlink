package agreement

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"slices"

	"github.com/WillBeebe/nexum/v3/adapter"
	"github.com/WillBeebe/nexum/v3/nex"
)

type accordPeerSync struct {
	AccordID     string                           `json:"accord_id"`
	Participants []string                         `json:"participants"`
	Steps        []peerEnvelopeStep               `json:"steps"`
	Acked        map[string]map[string]AckPayload `json:"acked"`
}

// OpenAccord creates an immutable Accord in the endpoint's private AccordStore,
// persists per-participant sync state, and returns the comlink-agreement-v2
// envelope bytes to send over an answered Comlink circuit.
func (s *Session) OpenAccord(spec nex.AccordSpec) (nex.AccordView, []byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.accords == nil {
		return nex.AccordView{}, nil, errors.New("agreement: accord store unavailable")
	}
	if !accordParticipant(spec, s.self.ID()) {
		return nex.AccordView{}, nil, adapter.ErrForeign
	}
	id, err := s.accords.Create(spec)
	if err != nil && !errors.Is(err, nex.ErrExists) {
		return nex.AccordView{}, nil, err
	}
	bundle, err := s.accords.Export(id)
	if err != nil {
		return nex.AccordView{}, nil, err
	}
	view, err := s.accords.View(id)
	if err != nil {
		return nex.AccordView{}, nil, err
	}
	specCopy := bundle.Spec
	raw, err := encode(Envelope{
		Kind:        kindAccordOpen,
		ProtocolID:  id,
		AccordSpec:  &specCopy,
		Sender:      s.self,
		CommandHash: id,
	})
	if err != nil {
		return nex.AccordView{}, nil, err
	}
	if err := s.recordAccordStepLocked(id, bundle.Spec.Participants, "__accord_open__", id, raw); err != nil {
		return nex.AccordView{}, nil, err
	}
	return view, raw, nil
}

// ApplyAccord verifies and commits one signed AccordCommand locally (signing
// with the handset identity if signature is omitted and cmd.Actor == self),
// persists peer sync state, and returns the comlink-agreement-v2 envelope bytes.
func (s *Session) ApplyAccord(accordID string, cmd nex.AccordCommand, signature []byte, height uint64) (nex.AccordView, []byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.accords == nil {
		return nex.AccordView{}, nil, errors.New("agreement: accord store unavailable")
	}
	if len(signature) == 0 && cmd.Actor == s.self.ID() {
		signature = nex.Sign(s.identity, nex.AccordCommandDomain, cmd)
	}
	receipt, err := s.accords.Apply(accordID, cmd, signature, height)
	if err != nil {
		return nex.AccordView{}, nil, err
	}
	bundle, err := s.accords.Export(accordID)
	if err != nil {
		return nex.AccordView{}, nil, err
	}
	view, err := s.accords.View(accordID)
	if err != nil {
		return nex.AccordView{}, nil, err
	}
	cmdCopy := cmd
	raw, err := encode(Envelope{
		Kind:        kindAccordApply,
		ProtocolID:  accordID,
		AccordCmd:   &cmdCopy,
		AccordSig:   bytes.Clone(signature),
		Sender:      s.self,
		CommandHash: receipt,
	})
	if err != nil {
		return nex.AccordView{}, nil, err
	}
	if err := s.recordAccordStepLocked(accordID, bundle.Spec.Participants, cmd.RequestID, receipt, raw); err != nil {
		return nex.AccordView{}, nil, err
	}
	return view, raw, nil
}

// ViewAccord returns the local AccordView and per-peer cryptographic convergence.
func (s *Session) ViewAccord(accordID string) (nex.AccordView, map[string]PeerSyncSummary, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.accords == nil {
		return nex.AccordView{}, nil, errors.New("agreement: accord store unavailable")
	}
	v, err := s.accords.View(accordID)
	if err != nil {
		return nex.AccordView{}, nil, err
	}
	conv, _ := s.accordConvergenceLocked(accordID)
	return v, conv, nil
}

// ExportAccord returns the offline-verifiable AccordBundle for accordID.
func (s *Session) ExportAccord(accordID string) (nex.AccordBundle, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.accords == nil {
		return nex.AccordBundle{}, errors.New("agreement: accord store unavailable")
	}
	return s.accords.Export(accordID)
}

// PendingAccordEnvelopes returns causal-order signed Accord envelopes not yet
// acknowledged by peerPublicID.
func (s *Session) PendingAccordEnvelopes(peerPublicID, accordID string) ([][]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.handoffs == nil {
		return nil, nil
	}
	ids := []string{accordID}
	if accordID == "" {
		var err error
		ids, err = s.listTrackedAccordsLocked()
		if err != nil {
			return nil, err
		}
	}
	var out [][]byte
	for _, aid := range ids {
		ps, err := s.loadAccordSyncLocked(aid)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, err
		}
		if !slices.Contains(ps.Participants, peerPublicID) {
			continue
		}
		acks := ps.Acked[peerPublicID]
		for _, st := range ps.Steps {
			if _, ok := acks[st.CommandHash]; !ok {
				out = append(out, bytes.Clone(st.Envelope))
			}
		}
	}
	return out, nil
}

// PrepareHandoff verifies a finalized Nexum TaskHandoff offline, saves the
// verified proof in the endpoint's private handoff store, and returns the
// comlink-agreement-v2 envelope bytes for wire transmission over `agree`.
func (s *Session) PrepareHandoff(h nex.TaskHandoff, expectedTaskID, expectedResultHash string) (nex.TaskResult, []byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	res, err := nex.VerifyTaskHandoff(h, expectedTaskID, expectedResultHash)
	if err != nil {
		return nex.TaskResult{}, nil, err
	}
	hCopy := h
	raw, err := encode(Envelope{
		Kind:               kindHandoff,
		ProtocolID:         expectedTaskID,
		Handoff:            &hCopy,
		ExpectedTaskID:     expectedTaskID,
		ExpectedResultHash: expectedResultHash,
		Sender:             s.self,
		CommandHash:        expectedResultHash,
	})
	if err != nil {
		return nex.TaskResult{}, nil, err
	}
	if s.handoffs != nil {
		hJSON, err := json.Marshal(hCopy)
		if err != nil {
			return nex.TaskResult{}, nil, err
		}
		if err := s.handoffs.Write("handoff_"+expectedTaskID, hJSON); err != nil {
			return nex.TaskResult{}, nil, err
		}
	}
	return res, raw, nil
}

// GetHandoff loads a previously verified TaskHandoff by taskID.
func (s *Session) GetHandoff(taskID string) (nex.TaskHandoff, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.handoffs == nil {
		return nex.TaskHandoff{}, nex.ErrNotFound
	}
	raw, err := s.handoffs.Read("handoff_" + taskID)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nex.TaskHandoff{}, nex.ErrNotFound
		}
		return nex.TaskHandoff{}, err
	}
	var h nex.TaskHandoff
	if err := json.Unmarshal(raw, &h); err != nil {
		return nex.TaskHandoff{}, err
	}
	return h, nil
}

func (s *Session) incomingAccordOpenLocked(env Envelope, rawPlain []byte) ([]byte, error) {
	if s.accords == nil || env.AccordSpec == nil || env.CommandHash != env.ProtocolID {
		return nil, adapter.ErrForeign
	}
	if !accordParticipant(*env.AccordSpec, s.self.ID()) || !accordParticipant(*env.AccordSpec, env.Sender.ID()) {
		return nil, adapter.ErrForeign
	}
	if env.AccordSpec.ID() != env.ProtocolID {
		return nil, adapter.ErrForeign
	}
	id, err := s.accords.Create(*env.AccordSpec)
	if err != nil && !errors.Is(err, nex.ErrExists) {
		return nil, err
	}
	if id != env.ProtocolID {
		return nil, adapter.ErrForeign
	}
	v, err := s.accords.View(id)
	if err != nil {
		return nil, err
	}
	if err := s.recordAccordStepLocked(id, env.AccordSpec.Participants, "__accord_open__", env.CommandHash, rawPlain); err != nil {
		return nil, err
	}
	ack := AckPayload{ProtocolID: id, CommandHash: env.CommandHash, ReceiptHead: v.Head, Phase: string(v.Phase)}
	_ = s.markAccordPeerAckLocked(id, env.Sender.ID(), ack)
	return s.signAckEnvelopeLocked(ack)
}

func (s *Session) incomingAccordApplyLocked(env Envelope, rawPlain []byte) ([]byte, error) {
	if s.accords == nil || env.AccordCmd == nil || len(env.AccordSig) == 0 {
		return nil, adapter.ErrForeign
	}
	bundle, err := s.accords.Export(env.ProtocolID)
	if err != nil {
		return nil, adapter.ErrForeign
	}
	if !accordParticipant(bundle.Spec, s.self.ID()) || !accordParticipant(bundle.Spec, env.Sender.ID()) {
		return nil, adapter.ErrForeign
	}
	cmd := *env.AccordCmd
	if cmd.AccordID != env.ProtocolID {
		return nil, adapter.ErrForeign
	}
	receipt, err := s.accords.Apply(env.ProtocolID, cmd, env.AccordSig, cmd.Height)
	if err != nil {
		return nil, err
	}
	if receipt != env.CommandHash {
		return nil, adapter.ErrForeign
	}
	v, err := s.accords.View(env.ProtocolID)
	if err != nil {
		return nil, err
	}
	if err := s.recordAccordStepLocked(env.ProtocolID, bundle.Spec.Participants, cmd.RequestID, receipt, rawPlain); err != nil {
		return nil, err
	}
	ack := AckPayload{ProtocolID: env.ProtocolID, CommandHash: receipt, ReceiptHead: v.Head, Phase: string(v.Phase)}
	_ = s.markAccordPeerAckLocked(env.ProtocolID, env.Sender.ID(), ack)
	return s.signAckEnvelopeLocked(ack)
}

func (s *Session) incomingHandoffLocked(env Envelope) ([]byte, error) {
	if env.Handoff == nil || env.ExpectedTaskID == "" || env.ExpectedResultHash == "" || env.ProtocolID != env.ExpectedTaskID {
		return nil, adapter.ErrForeign
	}
	res, err := nex.VerifyTaskHandoff(*env.Handoff, env.ExpectedTaskID, env.ExpectedResultHash)
	if err != nil {
		return nil, adapter.ErrForeign
	}
	if s.handoffs != nil {
		hJSON, merr := json.Marshal(env.Handoff)
		if merr != nil {
			return nil, merr
		}
		if werr := s.handoffs.Write("handoff_"+env.ExpectedTaskID, hJSON); werr != nil {
			return nil, werr
		}
	}
	ack := AckPayload{
		ProtocolID:  env.ExpectedTaskID,
		CommandHash: env.ExpectedResultHash,
		ReceiptHead: res.Head,
		Phase:       string(res.Outcome),
	}
	return s.signAckEnvelopeLocked(ack)
}

func (s *Session) signAckEnvelopeLocked(ack AckPayload) ([]byte, error) {
	sig := nex.Sign(s.identity, ackSignDomain, ack)
	return encode(Envelope{
		Kind:         kindAck,
		ProtocolID:   ack.ProtocolID,
		Ack:          &ack,
		AckSignature: sig,
		Sender:       s.self,
		CommandHash:  ack.CommandHash,
	})
}

func accordParticipant(spec nex.AccordSpec, id string) bool {
	for _, p := range spec.Participants {
		if p.ID() == id {
			return true
		}
	}
	return false
}

func (s *Session) listTrackedAccordsLocked() ([]string, error) {
	if s.handoffs == nil {
		return nil, nil
	}
	raw, err := s.handoffs.Read("__accord_list__")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var list []string
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, err
	}
	return list, nil
}

func (s *Session) loadAccordSyncLocked(accordID string) (accordPeerSync, error) {
	if s.handoffs == nil {
		return accordPeerSync{}, os.ErrNotExist
	}
	raw, err := s.handoffs.Read("accord_sync_" + accordID)
	if err != nil {
		return accordPeerSync{}, err
	}
	var ps accordPeerSync
	if err := json.Unmarshal(raw, &ps); err != nil {
		return accordPeerSync{}, err
	}
	if ps.Acked == nil {
		ps.Acked = make(map[string]map[string]AckPayload)
	}
	return ps, nil
}

func (s *Session) saveAccordSyncLocked(ps accordPeerSync) error {
	if s.handoffs == nil {
		return nil
	}
	raw, err := json.Marshal(ps)
	if err != nil {
		return err
	}
	if err := s.handoffs.Write("accord_sync_"+ps.AccordID, raw); err != nil {
		return err
	}
	list, err := s.listTrackedAccordsLocked()
	if err != nil {
		return err
	}
	if !slices.Contains(list, ps.AccordID) {
		list = append(list, ps.AccordID)
		lraw, err := json.Marshal(list)
		if err != nil {
			return err
		}
		if err := s.handoffs.Write("__accord_list__", lraw); err != nil {
			return err
		}
	}
	return nil
}

func (s *Session) recordAccordStepLocked(accordID string, participants []nex.Public, reqID, cmdHash string, envBytes []byte) error {
	ps, err := s.loadAccordSyncLocked(accordID)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if errors.Is(err, os.ErrNotExist) {
		pids := make([]string, 0, len(participants))
		for _, p := range participants {
			pids = append(pids, p.ID())
		}
		ps = accordPeerSync{
			AccordID:     accordID,
			Participants: pids,
			Acked:        make(map[string]map[string]AckPayload),
		}
	}
	for _, st := range ps.Steps {
		if st.CommandHash == cmdHash {
			return nil
		}
	}
	ps.Steps = append(ps.Steps, peerEnvelopeStep{
		RequestID:   reqID,
		CommandHash: cmdHash,
		Envelope:    bytes.Clone(envBytes),
	})
	return s.saveAccordSyncLocked(ps)
}

func (s *Session) markAccordPeerAckLocked(accordID, peerID string, ack AckPayload) error {
	if peerID == s.self.ID() {
		return nil
	}
	ps, err := s.loadAccordSyncLocked(accordID)
	if err != nil {
		return err
	}
	if !slices.Contains(ps.Participants, peerID) {
		return adapter.ErrForeign
	}
	stepIdx := -1
	for i, st := range ps.Steps {
		if st.CommandHash == ack.CommandHash {
			stepIdx = i
			break
		}
	}
	if stepIdx < 0 {
		return adapter.ErrForeign
	}
	if ps.Acked[peerID] == nil {
		ps.Acked[peerID] = make(map[string]AckPayload)
	}
	for i := 0; i <= stepIdx; i++ {
		ps.Acked[peerID][ps.Steps[i].CommandHash] = ack
	}
	return s.saveAccordSyncLocked(ps)
}

func (s *Session) accordConvergenceLocked(accordID string) (map[string]PeerSyncSummary, error) {
	ps, err := s.loadAccordSyncLocked(accordID)
	if err != nil {
		return nil, err
	}
	res := make(map[string]PeerSyncSummary)
	for _, pid := range ps.Participants {
		if pid == s.self.ID() {
			continue
		}
		acks := ps.Acked[pid]
		pending := 0
		var lastHead, lastPhase string
		for _, st := range ps.Steps {
			if ack, ok := acks[st.CommandHash]; ok {
				lastHead = ack.ReceiptHead
				lastPhase = ack.Phase
			} else {
				pending++
			}
		}
		res[pid] = PeerSyncSummary{
			PeerID:         pid,
			ConfirmedHead:  lastHead,
			ConfirmedPhase: lastPhase,
			PendingSteps:   pending,
			Converged:      len(ps.Steps) > 0 && pending == 0,
		}
	}
	return res, nil
}
