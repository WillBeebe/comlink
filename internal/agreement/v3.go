package agreement

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/WillBeebe/nexum/v3/adapter"
	"github.com/WillBeebe/nexum/v3/nex"
)

const (
	v3TwoPhaseListKey   = "__twophase_list__"
	v3CausalSoDListKey  = "__causalsod_list__"
	v3StreamingListKey  = "__streaming_list__"
	v3SyncListKey       = "__v3sync_list__"
	v3NXORBinaryMagic   = "NXOR\x01"
	v3SealedSlotApprove = "approve"
	v3SealedSlotDissent = "dissent"
)

// TwoPhaseAccordState holds durable persisted state for one v3 TwoPhaseSealedAccord
// inside the endpoint's AES-256-GCM .v3 store.
type TwoPhaseAccordState struct {
	SpecDigest        string                                   `json:"spec_digest"`
	Phase             nex.TwoPhaseAccordPhase                  `json:"phase"`
	Bundle            nex.TwoPhaseSealedAccordBundle           `json:"bundle"`
	ThresholdSnapshot *nex.TwoPhaseThresholdSnapshot           `json:"threshold_snapshot,omitempty"`
	ThresholdPartials []nex.TwoPhaseThresholdPartialDecryption `json:"threshold_partials,omitempty"`
	ThresholdTally    *nex.TwoPhaseThresholdTallyResult        `json:"threshold_tally,omitempty"`
}

// TwoPhaseAccordView summarizes one v3 TwoPhaseSealedAccord with convergence state.
type TwoPhaseAccordView struct {
	AccordID              string                     `json:"accord_id"`
	SpecDigest            string                     `json:"spec_digest"`
	Phase                 nex.TwoPhaseAccordPhase    `json:"phase"`
	ProposalCount         int                        `json:"proposal_count"`
	AttestCount           int                        `json:"attest_count"`
	FreezeCommitment      string                     `json:"freeze_commitment,omitempty"`
	BallotCount           int                        `json:"ballot_count"`
	ThresholdRequired     int                        `json:"threshold_required,omitempty"`
	ThresholdPartialCount int                        `json:"threshold_partial_count,omitempty"`
	WinningOptionID       string                     `json:"winning_option_id,omitempty"`
	DeadlockReason        nex.DeadlockReason         `json:"deadlock_reason,omitempty"`
	Peers                 map[string]PeerSyncSummary `json:"peers,omitempty"`
	State                 TwoPhaseAccordState        `json:"state"`
}

// VerifiedCausalSoDRecord stores a verified Nexum v3 CausalSoDProofBundle.
type VerifiedCausalSoDRecord struct {
	ProofID    string                     `json:"proof_id"`
	Digest     string                     `json:"digest"`
	VerifiedAt int64                      `json:"verified_at"`
	StageCount int                        `json:"stage_count"`
	ActorCount int                        `json:"actor_count"`
	Bundle     nex.CausalSoDProofBundle   `json:"bundle"`
	Peers      map[string]PeerSyncSummary `json:"peers,omitempty"`
}

// VerifiedStreamingReportRecord stores a strictly verified Nexum v3 SealSigned StreamingWorkReport.
type VerifiedStreamingReportRecord struct {
	TaskID           string                     `json:"task_id"`
	Generation       uint64                     `json:"generation"`
	WorkerID         string                     `json:"worker_id"`
	SealedRootDigest string                     `json:"sealed_root_digest"`
	CheckpointCount  int                        `json:"checkpoint_count"`
	FinalSummary     string                     `json:"final_summary"`
	VerifiedAt       int64                      `json:"verified_at"`
	WorkerPub        nex.Public                 `json:"worker_pub"`
	Report           nex.StreamingWorkReport    `json:"report"`
	Peers            map[string]PeerSyncSummary `json:"peers,omitempty"`
}

type v3PeerSync struct {
	ID           string                           `json:"id"`
	Participants []string                         `json:"participants"`
	Steps        []peerEnvelopeStep               `json:"steps"`
	Acked        map[string]map[string]AckPayload `json:"acked"`
}

type tpAttestSignPayload struct {
	AccordID   string            `json:"accord_id"`
	SpecDigest string            `json:"spec_digest"`
	AttesterID string            `json:"attester_id"`
	Height     uint64            `json:"height"`
	Payload    nex.AttestPayload `json:"payload"`
}

type tpFreezeSignPayload struct {
	AccordID         string `json:"accord_id"`
	SpecDigest       string `json:"spec_digest"`
	FreezeAuthority  string `json:"freeze_authority"`
	ProposalCount    int    `json:"proposal_count"`
	FreezeTimestamp  int64  `json:"freeze_timestamp"`
	CommitmentDigest string `json:"commitment_digest"`
}

type tpBallotSignPayload struct {
	AccordID               string                  `json:"accord_id"`
	SpecDigest             string                  `json:"spec_digest"`
	FreezeCommitmentDigest string                  `json:"freeze_commitment_digest"`
	ContextDigest          string                  `json:"context_digest"`
	VoterID                string                  `json:"voter_id"`
	Ballot                 nex.SealedBallotPayload `json:"ballot"`
	CastAt                 int64                   `json:"cast_at"`
}

func twoPhaseVerifyJSON(pub nex.Public, domain string, payload any, sig []byte) error {
	if err := pub.Validate(); err != nil {
		return fmt.Errorf("%w: %v", nex.ErrTwoPhaseSignature, err)
	}
	if len(sig) != ed25519.SignatureSize {
		return nex.ErrTwoPhaseSignature
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(raw)
	msg := make([]byte, 0, len(domain)+len(sum))
	msg = append(msg, domain...)
	msg = append(msg, sum[:]...)
	if !ed25519.Verify(pub.Signing, msg, sig) {
		return nex.ErrTwoPhaseSignature
	}
	return nil
}

func hashV3Object(domain string, v any) (string, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	_, _ = h.Write([]byte(domain))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(raw)
	return hex.EncodeToString(h.Sum(nil)), nil
}

func isValid64Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func twoPhaseParticipant(spec nex.TwoPhaseSealedAccordSpec, id string) (nex.Public, bool) {
	for _, p := range spec.Participants {
		if p.ID() == id {
			return p, true
		}
	}
	return nex.Public{}, false
}

func twoPhaseAttesterAllowed(spec nex.TwoPhaseSealedAccordSpec, id string) bool {
	if _, ok := twoPhaseParticipant(spec, id); !ok {
		return false
	}
	if len(spec.AuthorizedAttesters) == 0 {
		return true
	}
	return slices.Contains(spec.AuthorizedAttesters, id)
}

func twoPhaseVoterAllowed(spec nex.TwoPhaseSealedAccordSpec, id string) bool {
	for _, v := range spec.Voters {
		if v.Actor == id {
			return true
		}
	}
	return false
}

func (s *Session) reconcileV3Locked() error {
	if s.v3 == nil {
		return nil
	}
	expected := map[string]bool{}
	tpIDs, err := s.listV3IndexLocked(v3TwoPhaseListKey)
	if err != nil {
		return err
	}
	if len(tpIDs) > 0 {
		expected[filepath.Base(s.v3.fileForKey(v3TwoPhaseListKey))] = true
	}
	for _, id := range tpIDs {
		expected[filepath.Base(s.v3.fileForKey("twophase_"+id))] = true
		st, err := s.loadTwoPhaseStateLocked(id)
		if err != nil {
			return err
		}
		if st.Bundle.Spec.AccordID != id {
			return errors.New("agreement: corrupt v3 twophase accord record")
		}
		if st.Bundle.Freeze == nil && st.Phase == nex.TwoPhaseOpenProposals {
			acc, err := nex.NewTwoPhaseSealedAccord(st.Bundle.Spec)
			if err != nil {
				return err
			}
			for _, p := range st.Bundle.Proposals {
				if err := acc.RecordSignedProposal(p); err != nil {
					return err
				}
			}
			s.twoPhaseLive[id] = acc
		}
		keyFile := filepath.Base(s.v3.fileForKey("sealedkey_" + id))
		if _, statErr := os.Stat(filepath.Join(s.v3.dir, keyFile)); statErr == nil {
			rawKey, rerr := s.v3.Read("sealedkey_" + id)
			if rerr != nil {
				return rerr
			}
			var ks nex.SealedTallyPrivateState
			if uerr := json.Unmarshal(rawKey, &ks); uerr != nil {
				return uerr
			}
			expected[keyFile] = true
		}
	}

	sodIDs, err := s.listV3IndexLocked(v3CausalSoDListKey)
	if err != nil {
		return err
	}
	if len(sodIDs) > 0 {
		expected[filepath.Base(s.v3.fileForKey(v3CausalSoDListKey))] = true
	}
	for _, id := range sodIDs {
		expected[filepath.Base(s.v3.fileForKey("causalsod_"+id))] = true
		if _, err := s.loadCausalSoDLocked(id); err != nil {
			return err
		}
	}

	streamIDs, err := s.listV3IndexLocked(v3StreamingListKey)
	if err != nil {
		return err
	}
	if len(streamIDs) > 0 {
		expected[filepath.Base(s.v3.fileForKey(v3StreamingListKey))] = true
	}
	for _, id := range streamIDs {
		expected[filepath.Base(s.v3.fileForKey("streaming_"+id))] = true
		if _, err := s.loadStreamingReportLocked(id); err != nil {
			return err
		}
	}

	syncIDs, err := s.listV3IndexLocked(v3SyncListKey)
	if err != nil {
		return err
	}
	if len(syncIDs) > 0 {
		expected[filepath.Base(s.v3.fileForKey(v3SyncListKey))] = true
	}
	for _, id := range syncIDs {
		expected[filepath.Base(s.v3.fileForKey("v3sync_"+id))] = true
		if _, err := s.loadV3SyncLocked(id); err != nil {
			return err
		}
	}

	entries, err := os.ReadDir(s.v3.dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for _, ent := range entries {
		name := ent.Name()
		if ent.IsDir() || !strings.HasSuffix(name, ".sync") {
			continue
		}
		if !expected[name] {
			return errors.New("agreement: unindexed or corrupt v3 record")
		}
	}
	return nil
}

func (s *Session) listV3IndexLocked(key string) ([]string, error) {
	if s.v3 == nil {
		return nil, nil
	}
	raw, err := s.v3.Read(key)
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

func (s *Session) addV3IndexLocked(key, item string) error {
	list, err := s.listV3IndexLocked(key)
	if err != nil {
		return err
	}
	if slices.Contains(list, item) {
		return nil
	}
	list = append(list, item)
	raw, err := json.Marshal(list)
	if err != nil {
		return err
	}
	return s.v3.Write(key, raw)
}

func (s *Session) loadTwoPhaseStateLocked(accordID string) (TwoPhaseAccordState, error) {
	if s.v3 == nil {
		return TwoPhaseAccordState{}, errors.New("agreement: v3 store unavailable")
	}
	raw, err := s.v3.Read("twophase_" + accordID)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return TwoPhaseAccordState{}, nex.ErrNotFound
		}
		return TwoPhaseAccordState{}, err
	}
	var st TwoPhaseAccordState
	if err := json.Unmarshal(raw, &st); err != nil {
		return TwoPhaseAccordState{}, err
	}
	return st, nil
}

func (s *Session) saveTwoPhaseStateLocked(st TwoPhaseAccordState) error {
	if s.v3 == nil {
		return errors.New("agreement: v3 store unavailable")
	}
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	if err := s.v3.Write("twophase_"+st.Bundle.Spec.AccordID, raw); err != nil {
		return err
	}
	return s.addV3IndexLocked(v3TwoPhaseListKey, st.Bundle.Spec.AccordID)
}

func (s *Session) loadCausalSoDLocked(proofID string) (VerifiedCausalSoDRecord, error) {
	if s.v3 == nil {
		return VerifiedCausalSoDRecord{}, errors.New("agreement: v3 store unavailable")
	}
	raw, err := s.v3.Read("causalsod_" + proofID)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return VerifiedCausalSoDRecord{}, nex.ErrNotFound
		}
		return VerifiedCausalSoDRecord{}, err
	}
	var rec VerifiedCausalSoDRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return VerifiedCausalSoDRecord{}, err
	}
	return rec, nil
}

func (s *Session) loadStreamingReportLocked(taskID string) (VerifiedStreamingReportRecord, error) {
	if s.v3 == nil {
		return VerifiedStreamingReportRecord{}, errors.New("agreement: v3 store unavailable")
	}
	raw, err := s.v3.Read("streaming_" + taskID)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return VerifiedStreamingReportRecord{}, nex.ErrNotFound
		}
		return VerifiedStreamingReportRecord{}, err
	}
	var rec VerifiedStreamingReportRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return VerifiedStreamingReportRecord{}, err
	}
	return rec, nil
}

func (s *Session) loadV3SyncLocked(id string) (v3PeerSync, error) {
	if s.v3 == nil {
		return v3PeerSync{}, os.ErrNotExist
	}
	raw, err := s.v3.Read("v3sync_" + id)
	if err != nil {
		return v3PeerSync{}, err
	}
	var ps v3PeerSync
	if err := json.Unmarshal(raw, &ps); err != nil {
		return v3PeerSync{}, err
	}
	if ps.ID != id {
		return v3PeerSync{}, errors.New("agreement: corrupt v3 peer sync id")
	}
	if ps.Acked == nil {
		ps.Acked = make(map[string]map[string]AckPayload)
	}
	return ps, nil
}

func (s *Session) saveV3SyncLocked(ps v3PeerSync) error {
	if s.v3 == nil {
		return nil
	}
	raw, err := json.Marshal(ps)
	if err != nil {
		return err
	}
	if err := s.v3.Write("v3sync_"+ps.ID, raw); err != nil {
		return err
	}
	return s.addV3IndexLocked(v3SyncListKey, ps.ID)
}

func (s *Session) recordV3StepLocked(id string, participants []nex.Public, reqID, cmdHash string, envBytes []byte) error {
	ps, err := s.loadV3SyncLocked(id)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if errors.Is(err, os.ErrNotExist) {
		pids := make([]string, 0, len(participants))
		for _, p := range participants {
			if pid := p.ID(); pid != "" && !slices.Contains(pids, pid) {
				pids = append(pids, pid)
			}
		}
		ps = v3PeerSync{
			ID:           id,
			Participants: pids,
			Acked:        make(map[string]map[string]AckPayload),
		}
	} else {
		for _, p := range participants {
			if pid := p.ID(); pid != "" && !slices.Contains(ps.Participants, pid) {
				ps.Participants = append(ps.Participants, pid)
			}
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
	return s.saveV3SyncLocked(ps)
}

func (s *Session) markV3PeerAckLocked(id, peerID string, ack AckPayload) (bool, error) {
	ps, err := s.loadV3SyncLocked(id)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return true, err
	}
	if peerID == s.self.ID() {
		return true, nil
	}
	if !slices.Contains(ps.Participants, peerID) {
		return true, adapter.ErrForeign
	}
	stepIdx := -1
	for i, st := range ps.Steps {
		if st.CommandHash == ack.CommandHash {
			stepIdx = i
			break
		}
	}
	if stepIdx < 0 {
		return true, adapter.ErrForeign
	}
	if ps.Acked[peerID] == nil {
		ps.Acked[peerID] = make(map[string]AckPayload)
	}
	ps.Acked[peerID][ack.CommandHash] = ack
	return true, s.saveV3SyncLocked(ps)
}

func (s *Session) v3ConvergenceLocked(id string) (map[string]PeerSyncSummary, error) {
	ps, err := s.loadV3SyncLocked(id)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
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

// PendingV3Envelopes returns comlink-agreement-v3 wire envelopes for targetID
// (or all tracked v3 IDs when targetID == "") not yet acknowledged by peerPublicID.
func (s *Session) PendingV3Envelopes(peerPublicID, targetID string) ([][]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.v3 == nil {
		return nil, nil
	}
	ids := []string{targetID}
	if targetID == "" {
		var err error
		ids, err = s.listV3IndexLocked(v3SyncListKey)
		if err != nil {
			return nil, err
		}
	}
	var out [][]byte
	for _, id := range ids {
		ps, err := s.loadV3SyncLocked(id)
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

func (s *Session) twoPhaseViewLocked(st TwoPhaseAccordState) (TwoPhaseAccordView, error) {
	peers, err := s.v3ConvergenceLocked(st.Bundle.Spec.AccordID)
	if err != nil {
		return TwoPhaseAccordView{}, err
	}
	v := TwoPhaseAccordView{
		AccordID:              st.Bundle.Spec.AccordID,
		SpecDigest:            st.SpecDigest,
		Phase:                 st.Phase,
		ProposalCount:         len(st.Bundle.Proposals),
		AttestCount:           len(st.Bundle.Attests),
		BallotCount:           len(st.Bundle.Ballots),
		ThresholdPartialCount: len(st.ThresholdPartials),
		Peers:                 peers,
		State:                 st,
	}
	if st.Bundle.Spec.ThresholdPublicKey != nil {
		v.ThresholdRequired = st.Bundle.Spec.ThresholdPublicKey.Threshold
	}
	if st.Bundle.Freeze != nil {
		v.FreezeCommitment = st.Bundle.Freeze.CommitmentDigest
	}
	if st.Bundle.Tally != nil {
		v.WinningOptionID = st.Bundle.Tally.WinningOptionID
		v.DeadlockReason = st.Bundle.Tally.DeadlockReason
	}
	if st.ThresholdTally != nil {
		v.WinningOptionID = st.ThresholdTally.WinningOptionID
		v.DeadlockReason = st.ThresholdTally.DeadlockReason
	}
	return v, nil
}

func (s *Session) ensureLivePreFreezeLocked(st TwoPhaseAccordState) (*nex.TwoPhaseSealedAccord, error) {
	id := st.Bundle.Spec.AccordID
	// A peer can freeze proposals while this process has an open accord cached.
	// The persisted phase takes precedence, including after a session restart.
	if st.Bundle.Freeze != nil || st.Phase != nex.TwoPhaseOpenProposals {
		return nil, nex.ErrTwoPhasePhase
	}
	if acc, ok := s.twoPhaseLive[id]; ok {
		return acc, nil
	}
	acc, err := nex.NewTwoPhaseSealedAccord(st.Bundle.Spec)
	if err != nil {
		return nil, err
	}
	for _, p := range st.Bundle.Proposals {
		if err := acc.RecordSignedProposal(p); err != nil {
			return nil, err
		}
	}
	s.twoPhaseLive[id] = acc
	return acc, nil
}

// SaveTwoPhaseSealedKey encrypts and persists a single-authority SealedTallyPrivateState
// inside the endpoint's AES-256-GCM .v3 store (never exposed in views or wire messages).
func (s *Session) SaveTwoPhaseSealedKey(accordID string, key *nex.SealedTallyKey) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.v3 == nil {
		return errors.New("agreement: v3 store unavailable")
	}
	ps, err := key.ExportPrivateState()
	if err != nil {
		return err
	}
	raw, err := json.Marshal(ps)
	if err != nil {
		return err
	}
	return s.v3.Write("sealedkey_"+accordID, raw)
}

func (s *Session) loadTwoPhaseSealedKeyLocked(accordID string) (*nex.SealedTallyKey, error) {
	if s.v3 == nil {
		return nil, nex.ErrNotFound
	}
	raw, err := s.v3.Read("sealedkey_" + accordID)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nex.ErrNotFound
		}
		return nil, err
	}
	var ps nex.SealedTallyPrivateState
	if err := json.Unmarshal(raw, &ps); err != nil {
		return nil, err
	}
	return nex.RestoreSealedTallyKey(ps)
}

// OpenTwoPhaseAccord initializes a v3 TwoPhaseSealedAccord, persists it in .v3,
// and returns the comlink-agreement-v3 open envelope for wire distribution.
func (s *Session) OpenTwoPhaseAccord(spec nex.TwoPhaseSealedAccordSpec) (TwoPhaseAccordView, []byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := spec.Validate(); err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	if _, ok := twoPhaseParticipant(spec, s.self.ID()); !ok {
		return TwoPhaseAccordView{}, nil, adapter.ErrForeign
	}
	specDigestBytes, err := spec.SpecDigest()
	if err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	specDigest := hex.EncodeToString(specDigestBytes[:])
	sealed, _, gateErr := s.box.AdmissionSealed()
	if gateErr != nil {
		return TwoPhaseAccordView{}, nil, gateErr
	}
	existing, loadErr := s.loadTwoPhaseStateLocked(spec.AccordID)
	if loadErr != nil && !errors.Is(loadErr, nex.ErrNotFound) {
		return TwoPhaseAccordView{}, nil, loadErr
	}
	if sealed && errors.Is(loadErr, nex.ErrNotFound) {
		return TwoPhaseAccordView{}, nil, adapter.ErrAdmissionStopped
	}
	if loadErr == nil {
		if existing.SpecDigest != specDigest {
			return TwoPhaseAccordView{}, nil, adapter.ErrConflict
		}
		raw, err := encode(Envelope{
			Kind:         kindTwoPhaseOpen,
			ProtocolID:   spec.AccordID,
			TwoPhaseSpec: &existing.Bundle.Spec,
			Sender:       s.self,
			CommandHash:  specDigest,
		})
		if err != nil {
			return TwoPhaseAccordView{}, nil, err
		}
		view, err := s.twoPhaseViewLocked(existing)
		return view, raw, err
	}
	if spec.Nonce != "" {
		if err := s.checkAndBindNonceLocked(spec.Nonce, "twophase:"+spec.AccordID); err != nil {
			return TwoPhaseAccordView{}, nil, err
		}
	}
	acc, err := nex.NewTwoPhaseSealedAccord(spec)
	if err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	st := TwoPhaseAccordState{
		SpecDigest: specDigest,
		Phase:      acc.Phase(),
		Bundle:     acc.Bundle(),
	}
	if err := s.saveTwoPhaseStateLocked(st); err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	s.twoPhaseLive[spec.AccordID] = acc
	raw, err := encode(Envelope{
		Kind:         kindTwoPhaseOpen,
		ProtocolID:   spec.AccordID,
		TwoPhaseSpec: &st.Bundle.Spec,
		Sender:       s.self,
		CommandHash:  specDigest,
	})
	if err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	if err := s.recordV3StepLocked(spec.AccordID, spec.Participants, "twophase-open:"+spec.AccordID, specDigest, raw); err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	view, err := s.twoPhaseViewLocked(st)
	return view, raw, err
}

// ProposeTwoPhaseOption proposes and signs a Phase-1 candidate option and
// returns the comlink-agreement-v3 envelope.
func (s *Session) ProposeTwoPhaseOption(accordID string, opt nex.AccordOption, proposedAt int64) (TwoPhaseAccordView, []byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if proposedAt <= 0 {
		proposedAt = time.Now().Unix()
	}
	st, err := s.loadTwoPhaseStateLocked(accordID)
	if err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	acc, err := s.ensureLivePreFreezeLocked(st)
	if err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	prop, err := acc.ProposeOption(s.identity, opt, proposedAt)
	if err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	cmdHash, err := hashV3Object(nex.TwoPhaseProposalSignDomain, prop)
	if err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	st.Phase = acc.Phase()
	st.Bundle.Proposals = acc.Bundle().Proposals
	if err := s.saveTwoPhaseStateLocked(st); err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	raw, err := encode(Envelope{
		Kind:             kindTwoPhasePropose,
		ProtocolID:       accordID,
		TwoPhaseProposal: &prop,
		Sender:           s.self,
		CommandHash:      cmdHash,
	})
	if err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	if err := s.recordV3StepLocked(accordID, st.Bundle.Spec.Participants, fmt.Sprintf("propose-%d", prop.ProposalSeq), cmdHash, raw); err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	view, err := s.twoPhaseViewLocked(st)
	return view, raw, err
}

// AttestTwoPhaseEvidence replays and signs an upstream EvidenceSlot attestation
// for an open or frozen TwoPhaseSealedAccord.
func (s *Session) AttestTwoPhaseEvidence(accordID string, payload nex.AttestPayload, height uint64) (TwoPhaseAccordView, []byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.loadTwoPhaseStateLocked(accordID)
	if err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	if st.Phase != nex.TwoPhaseOpenProposals && st.Phase != nex.TwoPhaseSealedVoting {
		return TwoPhaseAccordView{}, nil, nex.ErrTwoPhasePhase
	}
	for _, prior := range st.Bundle.Attests {
		if prior.Payload.EvidenceID == payload.EvidenceID {
			return TwoPhaseAccordView{}, nil, nex.ErrTwoPhasePhase
		}
	}
	acc := s.twoPhaseLive[accordID]
	if st.Phase == nex.TwoPhaseSealedVoting && (acc == nil || acc.Phase() != st.Phase) {
		// A remote freeze has no local tally object. Use Nexum to validate
		// and sign the evidence without caching a new, open accord.
		acc, err = nex.NewTwoPhaseSealedAccord(st.Bundle.Spec)
		if err != nil {
			return TwoPhaseAccordView{}, nil, err
		}
	}
	if acc == nil {
		return TwoPhaseAccordView{}, nil, nex.ErrTwoPhasePhase
	}
	if _, err := acc.AttestEvidence(s.identity, payload, height); err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	attests := acc.Bundle().Attests
	if len(attests) == 0 {
		return TwoPhaseAccordView{}, nil, nex.ErrAccordEvidence
	}
	at := attests[len(attests)-1]
	st.Bundle.Attests = append(st.Bundle.Attests, at)
	cmdHash, err := hashV3Object(nex.TwoPhaseAttestSignDomain, at)
	if err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	if err := s.saveTwoPhaseStateLocked(st); err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	raw, err := encode(Envelope{
		Kind:           kindTwoPhaseAttest,
		ProtocolID:     accordID,
		TwoPhaseAttest: &at,
		Sender:         s.self,
		CommandHash:    cmdHash,
	})
	if err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	if err := s.recordV3StepLocked(accordID, st.Bundle.Spec.Participants, "attest-"+at.Payload.EvidenceID, cmdHash, raw); err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	view, err := s.twoPhaseViewLocked(st)
	return view, raw, err
}

// FreezeTwoPhaseProposals atomically closes Phase 1, commits FreezeOptionsCommitment,
// and transitions the Accord to TwoPhaseSealedVoting.
func (s *Session) FreezeTwoPhaseProposals(accordID string, freezeTimestamp int64) (TwoPhaseAccordView, []byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if freezeTimestamp <= 0 {
		freezeTimestamp = time.Now().Unix()
	}
	st, err := s.loadTwoPhaseStateLocked(accordID)
	if err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	acc, err := s.ensureLivePreFreezeLocked(st)
	if err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	freeze, err := acc.FreezeProposals(s.identity, freezeTimestamp)
	if err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	st.Phase = acc.Phase()
	st.Bundle.Freeze = acc.FreezeCommitment()
	if err := s.saveTwoPhaseStateLocked(st); err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	raw, err := encode(Envelope{
		Kind:           kindTwoPhaseFreeze,
		ProtocolID:     accordID,
		TwoPhaseFreeze: &freeze,
		Sender:         s.self,
		CommandHash:    freeze.CommitmentDigest,
	})
	if err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	if err := s.recordV3StepLocked(accordID, st.Bundle.Spec.Participants, "freeze-"+freeze.CommitmentDigest, freeze.CommitmentDigest, raw); err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	view, err := s.twoPhaseViewLocked(st)
	return view, raw, err
}

// VoteTwoPhaseSealed encrypts a binary NXOR01 CDS94 sealed ballot pinned to
// FreezeOptionsCommitment, records it locally, and returns the wire envelope.
func (s *Session) VoteTwoPhaseSealed(accordID string, choices map[string]nex.BallotPosition, rationaleHash string, castAt int64) (TwoPhaseAccordView, []byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.loadTwoPhaseStateLocked(accordID)
	if err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	if st.Bundle.Freeze == nil || st.Phase != nex.TwoPhaseSealedVoting {
		return TwoPhaseAccordView{}, nil, nex.ErrTwoPhasePhase
	}
	if castAt <= 0 {
		castAt = time.Now().Unix()
		if castAt < st.Bundle.Freeze.FreezeTimestamp {
			castAt = st.Bundle.Freeze.FreezeTimestamp
		}
	}
	if !twoPhaseVoterAllowed(st.Bundle.Spec, s.self.ID()) {
		return TwoPhaseAccordView{}, nil, nex.ErrTwoPhaseAuthority
	}
	ballot, err := nex.EncryptTwoPhaseSealedBallot(st.Bundle.Spec, *st.Bundle.Freeze, s.identity, choices, rationaleHash, castAt)
	if err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	if err := s.applyVerifiedBallotLocked(&st, ballot); err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	cmdHash, err := hashV3Object(nex.TwoPhaseBallotSignDomain, ballot)
	if err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	if err := s.saveTwoPhaseStateLocked(st); err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	raw, err := encode(Envelope{
		Kind:           kindTwoPhaseBallot,
		ProtocolID:     accordID,
		TwoPhaseBallot: &ballot,
		Sender:         s.self,
		CommandHash:    cmdHash,
	})
	if err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	if err := s.recordV3StepLocked(accordID, st.Bundle.Spec.Participants, "ballot-"+s.self.ID(), cmdHash, raw); err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	view, err := s.twoPhaseViewLocked(st)
	return view, raw, err
}

// TallyTwoPhaseAccord decrypts a single-authority TwoPhaseSealedAccord with
// GMR equality proofs, verifies the resulting bundle offline, persists it, and
// returns the wire envelope.
func (s *Session) TallyTwoPhaseAccord(accordID string, tallyKey *nex.SealedTallyKey, talliedAt int64) (TwoPhaseAccordView, []byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if tallyKey == nil {
		var lerr error
		tallyKey, lerr = s.loadTwoPhaseSealedKeyLocked(accordID)
		if lerr != nil {
			return TwoPhaseAccordView{}, nil, nex.ErrTwoPhaseAuthority
		}
	}
	st, err := s.loadTwoPhaseStateLocked(accordID)
	if err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	if st.Bundle.Freeze == nil || st.Phase != nex.TwoPhaseSealedVoting {
		return TwoPhaseAccordView{}, nil, nex.ErrTwoPhasePhase
	}
	acc, ok := s.twoPhaseLive[accordID]
	if !ok || acc.Phase() != nex.TwoPhaseSealedVoting {
		return TwoPhaseAccordView{}, nil, nex.ErrTwoPhasePhase
	}
	if talliedAt <= 0 {
		talliedAt = st.Bundle.Freeze.FreezeTimestamp
		for _, b := range st.Bundle.Ballots {
			if b.CastAt > talliedAt {
				talliedAt = b.CastAt
			}
		}
		if now := time.Now().Unix(); now > talliedAt {
			talliedAt = now
		}
	}
	if _, err := acc.Tally(s.identity, tallyKey, talliedAt); err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	bundle := acc.Bundle()
	if err := nex.VerifyTwoPhaseSealedAccord(bundle); err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	cmdHash, err := hashV3Object(nex.TwoPhaseTallySignDomain, bundle.Tally)
	if err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	st.Phase = acc.Phase()
	st.Bundle = bundle
	if err := s.saveTwoPhaseStateLocked(st); err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	raw, err := encode(Envelope{
		Kind:           kindTwoPhaseTally,
		ProtocolID:     accordID,
		TwoPhaseBundle: &bundle,
		Sender:         s.self,
		CommandHash:    cmdHash,
	})
	if err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	if err := s.recordV3StepLocked(accordID, st.Bundle.Spec.Participants, "tally-"+accordID, cmdHash, raw); err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	view, err := s.twoPhaseViewLocked(st)
	return view, raw, err
}

// PrepareTwoPhaseThresholdSnapshot computes the homomorphic Phase-2 aggregate
// ciphertext snapshot on a frozen threshold TwoPhaseSealedAccord (zero secret custody).
func (s *Session) PrepareTwoPhaseThresholdSnapshot(accordID string) (nex.TwoPhaseThresholdSnapshot, []byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.loadTwoPhaseStateLocked(accordID)
	if err != nil {
		return nex.TwoPhaseThresholdSnapshot{}, nil, err
	}
	if st.Bundle.Spec.ThresholdPublicKey == nil {
		return nex.TwoPhaseThresholdSnapshot{}, nil, nex.ErrTwoPhaseSpec
	}
	acc, ok := s.twoPhaseLive[accordID]
	if !ok {
		return nex.TwoPhaseThresholdSnapshot{}, nil, nex.ErrTwoPhasePhase
	}
	snap, err := nex.PrepareTwoPhaseThresholdSnapshot(acc, st.Bundle.Spec.ThresholdPublicKey)
	if err != nil {
		return nex.TwoPhaseThresholdSnapshot{}, nil, err
	}
	st.ThresholdSnapshot = &snap
	if err := s.saveTwoPhaseStateLocked(st); err != nil {
		return nex.TwoPhaseThresholdSnapshot{}, nil, err
	}
	raw, err := encode(Envelope{
		Kind:         kindTwoPhaseThresholdPartial,
		ProtocolID:   accordID,
		TwoPhaseSnap: &snap,
		Sender:       s.self,
		CommandHash:  snap.AggregateDigest,
	})
	if err != nil {
		return nex.TwoPhaseThresholdSnapshot{}, nil, err
	}
	if err := s.recordV3StepLocked(accordID, st.Bundle.Spec.Participants, "threshold-snap-"+snap.AggregateDigest, snap.AggregateDigest, raw); err != nil {
		return nex.TwoPhaseThresholdSnapshot{}, nil, err
	}
	return snap, raw, nil
}

// ComputeTwoPhaseThresholdPartial takes the local authority's ThresholdKeyShare from dist,
// computes its Ed25519-signed Chaum-Pedersen verifiable partial decryption over snap,
// verifies it fail-closed, stores it, and returns the wire envelope.
func (s *Session) ComputeTwoPhaseThresholdPartial(accordID string, snap nex.TwoPhaseThresholdSnapshot, dist *nex.ThresholdKeyDistribution, createdAt int64) (nex.TwoPhaseThresholdPartialDecryption, TwoPhaseAccordView, []byte, error) {
	if dist == nil {
		return nex.TwoPhaseThresholdPartialDecryption{}, TwoPhaseAccordView{}, nil, nex.ErrTwoPhaseAuthority
	}
	s.mu.Lock()
	st, err := s.loadTwoPhaseStateLocked(accordID)
	s.mu.Unlock()
	if err != nil {
		return nex.TwoPhaseThresholdPartialDecryption{}, TwoPhaseAccordView{}, nil, err
	}
	if st.Bundle.Spec.ThresholdPublicKey == nil {
		return nex.TwoPhaseThresholdPartialDecryption{}, TwoPhaseAccordView{}, nil, nex.ErrTwoPhaseSpec
	}
	share, ok := dist.TakeShare(s.self.ID())
	if !ok || share == nil {
		return nex.TwoPhaseThresholdPartialDecryption{}, TwoPhaseAccordView{}, nil, nex.ErrTwoPhaseAuthority
	}
	defer share.Wipe()
	if createdAt <= 0 {
		createdAt = time.Now().Unix()
		if st.Bundle.Freeze != nil && createdAt < st.Bundle.Freeze.FreezeTimestamp {
			createdAt = st.Bundle.Freeze.FreezeTimestamp
		}
		for _, b := range st.Bundle.Ballots {
			if b.CastAt > createdAt {
				createdAt = b.CastAt
			}
		}
	}
	partial, err := nex.ComputeTwoPhaseThresholdPartial(
		st.Bundle.Spec.ThresholdPublicKey,
		st.Bundle.Spec.ThresholdAuthorities,
		snap,
		s.identity,
		share,
		createdAt,
	)
	if err != nil {
		return nex.TwoPhaseThresholdPartialDecryption{}, TwoPhaseAccordView{}, nil, err
	}
	view, raw, err := s.SubmitTwoPhaseThresholdPartial(accordID, snap, partial)
	return partial, view, raw, err
}

// SubmitTwoPhaseThresholdPartial verifies a Chaum-Pedersen TwoPhaseThresholdPartialDecryption
// against the Accord's pinned ThresholdPublicKey & Authorities, stores it, and
// returns the comlink-agreement-v3 envelope.
func (s *Session) SubmitTwoPhaseThresholdPartial(accordID string, snap nex.TwoPhaseThresholdSnapshot, partial nex.TwoPhaseThresholdPartialDecryption) (TwoPhaseAccordView, []byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.loadTwoPhaseStateLocked(accordID)
	if err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	if err := s.applyVerifiedThresholdPartialLocked(&st, snap, &partial); err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	cmdHash, err := hashV3Object(nex.TwoPhaseThresholdPartialSignDomain, partial)
	if err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	if err := s.saveTwoPhaseStateLocked(st); err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	raw, err := encode(Envelope{
		Kind:            kindTwoPhaseThresholdPartial,
		ProtocolID:      accordID,
		TwoPhaseSnap:    &snap,
		TwoPhasePartial: &partial,
		Sender:          s.self,
		CommandHash:     cmdHash,
	})
	if err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	if err := s.recordV3StepLocked(accordID, st.Bundle.Spec.Participants, fmt.Sprintf("partial-%d-%s", partial.AuthorityIndex, snap.AggregateDigest), cmdHash, raw); err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	view, err := s.twoPhaseViewLocked(st)
	return view, raw, err
}

// FinalizeTwoPhaseThresholdTally combines >= t verified Chaum-Pedersen partial
// decryptions via Lagrange interpolation, verifies the complete threshold bundle
// offline, persists it, and returns the comlink-agreement-v3 envelope.
func (s *Session) FinalizeTwoPhaseThresholdTally(accordID string, talliedAt int64) (nex.TwoPhaseThresholdAccordBundle, TwoPhaseAccordView, []byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.loadTwoPhaseStateLocked(accordID)
	if err != nil {
		return nex.TwoPhaseThresholdAccordBundle{}, TwoPhaseAccordView{}, nil, err
	}
	if st.Bundle.Spec.ThresholdPublicKey == nil {
		return nex.TwoPhaseThresholdAccordBundle{}, TwoPhaseAccordView{}, nil, nex.ErrTwoPhaseSpec
	}
	acc, ok := s.twoPhaseLive[accordID]
	if !ok || acc.Phase() != nex.TwoPhaseSealedVoting {
		return nex.TwoPhaseThresholdAccordBundle{}, TwoPhaseAccordView{}, nil, nex.ErrTwoPhasePhase
	}
	tbundle, err := nex.FinalizeTwoPhaseThresholdTally(
		acc,
		st.Bundle.Spec.ThresholdPublicKey,
		st.Bundle.Spec.ThresholdAuthorities,
		st.ThresholdPartials,
		talliedAt,
	)
	if err != nil {
		return nex.TwoPhaseThresholdAccordBundle{}, TwoPhaseAccordView{}, nil, err
	}
	if err := nex.VerifyTwoPhaseThresholdAccord(tbundle); err != nil {
		return nex.TwoPhaseThresholdAccordBundle{}, TwoPhaseAccordView{}, nil, err
	}
	st.Phase = acc.Phase()
	st.Bundle = tbundle.Accord
	st.ThresholdTally = tbundle.ThresholdTally
	cmdHash := tbundle.ThresholdTally.TallyDigest
	if err := s.saveTwoPhaseStateLocked(st); err != nil {
		return nex.TwoPhaseThresholdAccordBundle{}, TwoPhaseAccordView{}, nil, err
	}
	raw, err := encode(Envelope{
		Kind:                    kindTwoPhaseTally,
		ProtocolID:              accordID,
		TwoPhaseThresholdBundle: &tbundle,
		Sender:                  s.self,
		CommandHash:             cmdHash,
	})
	if err != nil {
		return nex.TwoPhaseThresholdAccordBundle{}, TwoPhaseAccordView{}, nil, err
	}
	if err := s.recordV3StepLocked(accordID, st.Bundle.Spec.Participants, "threshold-tally-"+accordID, cmdHash, raw); err != nil {
		return nex.TwoPhaseThresholdAccordBundle{}, TwoPhaseAccordView{}, nil, err
	}
	view, err := s.twoPhaseViewLocked(st)
	return tbundle, view, raw, err
}

// ViewTwoPhaseAccord returns the current persisted TwoPhaseAccordView.
func (s *Session) ViewTwoPhaseAccord(accordID string) (TwoPhaseAccordView, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.loadTwoPhaseStateLocked(accordID)
	if err != nil {
		return TwoPhaseAccordView{}, err
	}
	return s.twoPhaseViewLocked(st)
}

// Self returns the local endpoint public identity bound to this Session.
func (s *Session) Self() nex.Public {
	return s.self
}

// ExportTwoPhaseBundle returns the stored TwoPhaseSealedAccordBundle.
func (s *Session) ExportTwoPhaseBundle(accordID string) (nex.TwoPhaseSealedAccordBundle, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.loadTwoPhaseStateLocked(accordID)
	if err != nil {
		return nex.TwoPhaseSealedAccordBundle{}, err
	}
	return st.Bundle, nil
}

// ExportTwoPhaseThresholdBundle returns the finalized TwoPhaseThresholdAccordBundle.
func (s *Session) ExportTwoPhaseThresholdBundle(accordID string) (nex.TwoPhaseThresholdAccordBundle, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.loadTwoPhaseStateLocked(accordID)
	if err != nil {
		return nex.TwoPhaseThresholdAccordBundle{}, err
	}
	if st.ThresholdTally == nil {
		return nex.TwoPhaseThresholdAccordBundle{}, nex.ErrTwoPhasePhase
	}
	return nex.TwoPhaseThresholdAccordBundle{
		Accord:         st.Bundle,
		ThresholdTally: st.ThresholdTally,
	}, nil
}

// VerifyAndStoreCausalSoD runs nex.VerifyCausalSoDProof fail-closed, persists the
// verified proof bundle, and returns the comlink-agreement-v3 envelope.
func (s *Session) VerifyAndStoreCausalSoD(proofID string, bundle nex.CausalSoDProofBundle, participants []nex.Public) (VerifiedCausalSoDRecord, []byte, error) {
	if err := nex.VerifyCausalSoDProof(bundle); err != nil {
		return VerifiedCausalSoDRecord{}, nil, err
	}
	digest, err := hashV3Object("comlink-causal-sod/v3", bundle)
	if err != nil {
		return VerifiedCausalSoDRecord{}, nil, err
	}
	if strings.TrimSpace(proofID) == "" {
		proofID = "sod-" + digest[:16]
	}
	if err := adapterID(proofID); err != nil {
		return VerifiedCausalSoDRecord{}, nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if existing, lerr := s.loadCausalSoDLocked(proofID); lerr == nil {
		if existing.Digest != digest {
			return VerifiedCausalSoDRecord{}, nil, adapter.ErrConflict
		}
		existing.Peers, _ = s.v3ConvergenceLocked(proofID)
		raw, err := encode(Envelope{
			Kind:        kindCausalSoD,
			ProtocolID:  proofID,
			CausalSoD:   &existing.Bundle,
			Sender:      s.self,
			CommandHash: digest,
		})
		return existing, raw, err
	} else if !errors.Is(lerr, nex.ErrNotFound) {
		return VerifiedCausalSoDRecord{}, nil, lerr
	}

	rec := VerifiedCausalSoDRecord{
		ProofID:    proofID,
		Digest:     digest,
		VerifiedAt: time.Now().Unix(),
		StageCount: len(bundle.Stages),
		ActorCount: len(bundle.Actors),
		Bundle:     bundle,
	}
	rawRec, err := json.Marshal(rec)
	if err != nil {
		return VerifiedCausalSoDRecord{}, nil, err
	}
	if err := s.v3.Write("causalsod_"+proofID, rawRec); err != nil {
		return VerifiedCausalSoDRecord{}, nil, err
	}
	if err := s.addV3IndexLocked(v3CausalSoDListKey, proofID); err != nil {
		return VerifiedCausalSoDRecord{}, nil, err
	}
	raw, err := encode(Envelope{
		Kind:        kindCausalSoD,
		ProtocolID:  proofID,
		CausalSoD:   &bundle,
		Sender:      s.self,
		CommandHash: digest,
	})
	if err != nil {
		return VerifiedCausalSoDRecord{}, nil, err
	}
	if len(participants) > 0 {
		if err := s.recordV3StepLocked(proofID, participants, "causalsod-"+proofID, digest, raw); err != nil {
			return VerifiedCausalSoDRecord{}, nil, err
		}
	}
	rec.Peers, _ = s.v3ConvergenceLocked(proofID)
	return rec, raw, nil
}

// GetCausalSoD returns a previously verified CausalSoDProofBundle record.
func (s *Session) GetCausalSoD(proofID string) (VerifiedCausalSoDRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, err := s.loadCausalSoDLocked(proofID)
	if err != nil {
		return VerifiedCausalSoDRecord{}, err
	}
	rec.Peers, _ = s.v3ConvergenceLocked(proofID)
	return rec, nil
}

// VerifyAndStoreStreamingReport runs nex.VerifyStreamingWorkReportStrict (requiring
// SealSigned) fail-closed, persists the verified report, and returns the wire envelope.
func (s *Session) VerifyAndStoreStreamingReport(workerPub nex.Public, report nex.StreamingWorkReport, participants []nex.Public) (VerifiedStreamingReportRecord, []byte, error) {
	if err := nex.VerifyStreamingWorkReportStrict(workerPub, &report); err != nil {
		return VerifiedStreamingReportRecord{}, nil, err
	}
	if err := adapterID(report.TaskID); err != nil {
		return VerifiedStreamingReportRecord{}, nil, err
	}
	cmdHash := report.SealedRootDigest
	s.mu.Lock()
	defer s.mu.Unlock()
	if existing, lerr := s.loadStreamingReportLocked(report.TaskID); lerr == nil {
		if existing.SealedRootDigest != cmdHash {
			return VerifiedStreamingReportRecord{}, nil, adapter.ErrConflict
		}
		existing.Peers, _ = s.v3ConvergenceLocked(report.TaskID)
		raw, err := encode(Envelope{
			Kind:            kindStreamingReport,
			ProtocolID:      report.TaskID,
			StreamingReport: &existing.Report,
			WorkerPub:       &existing.WorkerPub,
			Sender:          s.self,
			CommandHash:     cmdHash,
		})
		return existing, raw, err
	} else if !errors.Is(lerr, nex.ErrNotFound) {
		return VerifiedStreamingReportRecord{}, nil, lerr
	}

	rec := VerifiedStreamingReportRecord{
		TaskID:           report.TaskID,
		Generation:       report.Generation,
		WorkerID:         report.WorkerID,
		SealedRootDigest: cmdHash,
		CheckpointCount:  len(report.Checkpoints),
		FinalSummary:     report.FinalSummary,
		VerifiedAt:       time.Now().Unix(),
		WorkerPub:        workerPub,
		Report:           report,
	}
	rawRec, err := json.Marshal(rec)
	if err != nil {
		return VerifiedStreamingReportRecord{}, nil, err
	}
	if err := s.v3.Write("streaming_"+report.TaskID, rawRec); err != nil {
		return VerifiedStreamingReportRecord{}, nil, err
	}
	if err := s.addV3IndexLocked(v3StreamingListKey, report.TaskID); err != nil {
		return VerifiedStreamingReportRecord{}, nil, err
	}
	raw, err := encode(Envelope{
		Kind:            kindStreamingReport,
		ProtocolID:      report.TaskID,
		StreamingReport: &report,
		WorkerPub:       &workerPub,
		Sender:          s.self,
		CommandHash:     cmdHash,
	})
	if err != nil {
		return VerifiedStreamingReportRecord{}, nil, err
	}
	if len(participants) > 0 {
		if err := s.recordV3StepLocked(report.TaskID, participants, "streaming-"+report.TaskID, cmdHash, raw); err != nil {
			return VerifiedStreamingReportRecord{}, nil, err
		}
	}
	rec.Peers, _ = s.v3ConvergenceLocked(report.TaskID)
	return rec, raw, nil
}

// GetStreamingReport returns a previously verified StreamingWorkReport record by taskID.
func (s *Session) GetStreamingReport(taskID string) (VerifiedStreamingReportRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, err := s.loadStreamingReportLocked(taskID)
	if err != nil {
		return VerifiedStreamingReportRecord{}, err
	}
	rec.Peers, _ = s.v3ConvergenceLocked(taskID)
	return rec, nil
}

func (s *Session) incomingV3Locked(env Envelope, rawPlain []byte) ([]byte, error) {
	switch env.Kind {
	case kindTwoPhaseOpen:
		return s.incomingTwoPhaseOpenLocked(env, rawPlain)
	case kindTwoPhasePropose:
		return s.incomingTwoPhaseProposeLocked(env, rawPlain)
	case kindTwoPhaseAttest:
		return s.incomingTwoPhaseAttestLocked(env, rawPlain)
	case kindTwoPhaseFreeze:
		return s.incomingTwoPhaseFreezeLocked(env, rawPlain)
	case kindTwoPhaseBallot:
		return s.incomingTwoPhaseBallotLocked(env, rawPlain)
	case kindTwoPhaseTally:
		return s.incomingTwoPhaseTallyLocked(env, rawPlain)
	case kindTwoPhaseThresholdPartial:
		return s.incomingTwoPhaseThresholdPartialLocked(env, rawPlain)
	case kindCausalSoD:
		return s.incomingCausalSoDLocked(env, rawPlain)
	case kindStreamingReport:
		return s.incomingStreamingReportLocked(env, rawPlain)
	default:
		return nil, adapter.ErrForeign
	}
}

func (s *Session) incomingTwoPhaseOpenLocked(env Envelope, rawPlain []byte) ([]byte, error) {
	spec := *env.TwoPhaseSpec
	if err := spec.Validate(); err != nil {
		return nil, adapter.ErrForeign
	}
	if _, ok := twoPhaseParticipant(spec, s.self.ID()); !ok {
		return nil, adapter.ErrForeign
	}
	if _, ok := twoPhaseParticipant(spec, env.Sender.ID()); !ok {
		return nil, adapter.ErrForeign
	}
	specDigestBytes, err := spec.SpecDigest()
	if err != nil {
		return nil, adapter.ErrForeign
	}
	specDigest := hex.EncodeToString(specDigestBytes[:])
	if env.CommandHash != specDigest || spec.AccordID != env.ProtocolID {
		return nil, adapter.ErrForeign
	}
	existing, lerr := s.loadTwoPhaseStateLocked(spec.AccordID)
	if lerr != nil && !errors.Is(lerr, nex.ErrNotFound) {
		return nil, lerr
	}
	if lerr == nil {
		if existing.SpecDigest != specDigest {
			return nil, adapter.ErrForeign
		}
		ack := AckPayload{ProtocolID: spec.AccordID, CommandHash: env.CommandHash, ReceiptHead: specDigest, Phase: string(existing.Phase)}
		_, _ = s.markV3PeerAckLocked(spec.AccordID, env.Sender.ID(), ack)
		return s.signAckEnvelopeLocked(ack)
	}
	acc, err := nex.NewTwoPhaseSealedAccord(spec)
	if err != nil {
		return nil, err
	}
	st := TwoPhaseAccordState{
		SpecDigest: specDigest,
		Phase:      acc.Phase(),
		Bundle:     acc.Bundle(),
	}
	if err := s.saveTwoPhaseStateLocked(st); err != nil {
		return nil, err
	}
	s.twoPhaseLive[spec.AccordID] = acc
	ack := AckPayload{ProtocolID: spec.AccordID, CommandHash: env.CommandHash, ReceiptHead: specDigest, Phase: string(st.Phase)}
	_, _ = s.markV3PeerAckLocked(spec.AccordID, env.Sender.ID(), ack)
	return s.signAckEnvelopeLocked(ack)
}

func (s *Session) incomingTwoPhaseProposeLocked(env Envelope, rawPlain []byte) ([]byte, error) {
	prop := *env.TwoPhaseProposal
	cmdHash, err := hashV3Object(nex.TwoPhaseProposalSignDomain, prop)
	if err != nil || cmdHash != env.CommandHash {
		return nil, adapter.ErrForeign
	}
	st, err := s.loadTwoPhaseStateLocked(env.ProtocolID)
	if err != nil {
		return nil, adapter.ErrForeign
	}
	if _, ok := twoPhaseParticipant(st.Bundle.Spec, env.Sender.ID()); !ok {
		return nil, adapter.ErrForeign
	}
	for _, existing := range st.Bundle.Proposals {
		if existing.ProposalSeq == prop.ProposalSeq && existing.Option.ID == prop.Option.ID && bytes.Equal(existing.Signature, prop.Signature) {
			ack := AckPayload{ProtocolID: env.ProtocolID, CommandHash: env.CommandHash, ReceiptHead: cmdHash, Phase: string(st.Phase)}
			_, _ = s.markV3PeerAckLocked(env.ProtocolID, env.Sender.ID(), ack)
			return s.signAckEnvelopeLocked(ack)
		}
	}
	acc, err := s.ensureLivePreFreezeLocked(st)
	if err != nil {
		return nil, err
	}
	if err := acc.RecordSignedProposal(prop); err != nil {
		return nil, err
	}
	st.Phase = acc.Phase()
	st.Bundle.Proposals = acc.Bundle().Proposals
	if err := s.saveTwoPhaseStateLocked(st); err != nil {
		return nil, err
	}
	ack := AckPayload{ProtocolID: env.ProtocolID, CommandHash: env.CommandHash, ReceiptHead: cmdHash, Phase: string(st.Phase)}
	_, _ = s.markV3PeerAckLocked(env.ProtocolID, env.Sender.ID(), ack)
	return s.signAckEnvelopeLocked(ack)
}

func verifyAttestPayloadForSlot(slot nex.EvidenceSlot, payload nex.AttestPayload) error {
	switch slot.Kind {
	case nex.EvidenceTaskHandoff:
		if payload.Handoff == nil || payload.Protocol != nil {
			return nex.ErrAccordEvidence
		}
		h := *payload.Handoff
		if h.Task.GoalID != slot.GoalID || h.Task.ID() != slot.TaskID ||
			h.Task.Authority.ID() != slot.ExpectedAuthority ||
			h.Protocol.Spec.Version != nex.ProtocolVersionV2 {
			return nex.ErrAccordEvidence
		}
		if slot.MinGeneration > 0 && h.Protocol.Spec.Generation < slot.MinGeneration {
			return nex.ErrAccordEvidence
		}
		expectedResHash := slot.ExpectedResultHash
		if expectedResHash == "" {
			expectedResHash = nex.Hash(h.Result)
		}
		res, err := nex.VerifyTaskHandoff(h, slot.TaskID, expectedResHash)
		if err != nil {
			return nex.ErrAccordEvidence
		}
		if _, err := nex.VerifyProtocolBundle(h.Protocol, h.Claim.ProtocolID, res.Head); err != nil {
			return nex.ErrAccordEvidence
		}
		return nil
	case nex.EvidenceProtocolBundle:
		if payload.Protocol == nil || payload.Handoff != nil {
			return nex.ErrAccordEvidence
		}
		b := *payload.Protocol
		if b.Spec.Version != nex.ProtocolVersionV2 || len(b.Events) == 0 || b.Spec.Initiator != slot.ExpectedAuthority {
			return nex.ErrAccordEvidence
		}
		head := b.Events[len(b.Events)-1].ReceiptHash
		if !isValid64Hex(head) {
			return nex.ErrAccordEvidence
		}
		if slot.ExpectedHead != "" && head != slot.ExpectedHead {
			return nex.ErrAccordEvidence
		}
		view, err := nex.VerifyProtocolBundle(b, slot.ProtocolID, head)
		if err != nil {
			return nex.ErrAccordEvidence
		}
		if view.Phase != "complete" && view.Phase != "incomplete" {
			return nex.ErrAccordEvidence
		}
		return nil
	default:
		return nex.ErrAccordEvidence
	}
}

func (s *Session) incomingTwoPhaseAttestLocked(env Envelope, rawPlain []byte) ([]byte, error) {
	at := *env.TwoPhaseAttest
	cmdHash, err := hashV3Object(nex.TwoPhaseAttestSignDomain, at)
	if err != nil || cmdHash != env.CommandHash {
		return nil, adapter.ErrForeign
	}
	st, err := s.loadTwoPhaseStateLocked(env.ProtocolID)
	if err != nil {
		return nil, adapter.ErrForeign
	}
	if _, ok := twoPhaseParticipant(st.Bundle.Spec, env.Sender.ID()); !ok {
		return nil, adapter.ErrForeign
	}
	if st.Phase == nex.TwoPhaseTallied {
		return nil, nex.ErrTwoPhasePhase
	}
	if at.AccordID != st.Bundle.Spec.AccordID || at.SpecDigest != st.SpecDigest || at.Height == 0 {
		return nil, nex.ErrAccordEvidence
	}
	if !twoPhaseAttesterAllowed(st.Bundle.Spec, at.AttesterID) {
		return nil, nex.ErrTwoPhaseAuthority
	}
	aPub, ok := twoPhaseParticipant(st.Bundle.Spec, at.AttesterID)
	if !ok {
		return nil, nex.ErrTwoPhaseAuthority
	}
	if err := twoPhaseVerifyJSON(aPub, nex.TwoPhaseAttestSignDomain, tpAttestSignPayload{
		AccordID:   at.AccordID,
		SpecDigest: at.SpecDigest,
		AttesterID: at.AttesterID,
		Height:     at.Height,
		Payload:    at.Payload,
	}, at.Signature); err != nil {
		return nil, err
	}
	var slot *nex.EvidenceSlot
	for i := range st.Bundle.Spec.Evidence {
		if st.Bundle.Spec.Evidence[i].ID == at.Payload.EvidenceID {
			slot = &st.Bundle.Spec.Evidence[i]
			break
		}
	}
	if slot == nil {
		return nil, nex.ErrAccordEvidence
	}
	if slot.RequiredAttester != "" && at.AttesterID != slot.RequiredAttester {
		return nil, nex.ErrTwoPhaseAuthority
	}
	for _, existing := range st.Bundle.Attests {
		if existing.Payload.EvidenceID == at.Payload.EvidenceID {
			if bytes.Equal(existing.Signature, at.Signature) && existing.Height == at.Height {
				ack := AckPayload{ProtocolID: env.ProtocolID, CommandHash: env.CommandHash, ReceiptHead: cmdHash, Phase: string(st.Phase)}
				_, _ = s.markV3PeerAckLocked(env.ProtocolID, env.Sender.ID(), ack)
				return s.signAckEnvelopeLocked(ack)
			}
			return nil, nex.ErrAccordEvidence
		}
	}
	if err := verifyAttestPayloadForSlot(*slot, at.Payload); err != nil {
		return nil, err
	}
	st.Bundle.Attests = append(st.Bundle.Attests, at)
	if err := s.saveTwoPhaseStateLocked(st); err != nil {
		return nil, err
	}
	ack := AckPayload{ProtocolID: env.ProtocolID, CommandHash: env.CommandHash, ReceiptHead: cmdHash, Phase: string(st.Phase)}
	_, _ = s.markV3PeerAckLocked(env.ProtocolID, env.Sender.ID(), ack)
	return s.signAckEnvelopeLocked(ack)
}

func (s *Session) incomingTwoPhaseFreezeLocked(env Envelope, _ []byte) ([]byte, error) {
	f := *env.TwoPhaseFreeze
	st, err := s.loadTwoPhaseStateLocked(env.ProtocolID)
	if err != nil {
		return nil, adapter.ErrForeign
	}
	spec := st.Bundle.Spec
	if f.AccordID != spec.AccordID || f.SpecDigest != st.SpecDigest || f.FreezeAuthority != spec.FreezeAuthority ||
		env.Sender.ID() != spec.FreezeAuthority || env.CommandHash != f.CommitmentDigest {
		return nil, adapter.ErrForeign
	}
	if f.FreezeTimestamp <= 0 || f.ProposalCount != len(st.Bundle.Proposals) || len(st.Bundle.Proposals) < spec.MinProposals {
		return nil, nex.ErrTwoPhaseFreezeMismatch
	}
	for _, prop := range st.Bundle.Proposals {
		if prop.ProposedAt > f.FreezeTimestamp {
			return nil, nex.ErrTwoPhaseFreezeMismatch
		}
	}
	fPub, ok := twoPhaseParticipant(spec, f.FreezeAuthority)
	if !ok {
		return nil, nex.ErrTwoPhaseAuthority
	}
	specDigestBytes, err := spec.SpecDigest()
	if err != nil {
		return nil, err
	}
	accumulated := make([]nex.AccordOption, 0, len(spec.GenesisOptions)+len(st.Bundle.Proposals))
	accumulated = append(accumulated, spec.GenesisOptions...)
	for _, prop := range st.Bundle.Proposals {
		accumulated = append(accumulated, prop.Option)
	}
	slices.SortFunc(accumulated, func(a, b nex.AccordOption) int {
		return strings.Compare(a.ID, b.ID)
	})
	if len(f.Options) != len(accumulated) {
		return nil, nex.ErrTwoPhaseFreezeMismatch
	}
	for i := range accumulated {
		b1, err1 := json.Marshal(accumulated[i])
		b2, err2 := json.Marshal(f.Options[i])
		if err1 != nil || err2 != nil || !bytes.Equal(b1, b2) {
			return nil, nex.ErrTwoPhaseFreezeMismatch
		}
	}
	expectedDigest, err := nex.ComputeFreezeOptionsCommitment(spec.AccordID, specDigestBytes, accumulated, len(st.Bundle.Proposals), f.FreezeTimestamp)
	if err != nil || expectedDigest != f.CommitmentDigest {
		return nil, nex.ErrTwoPhaseFreezeMismatch
	}
	if err := twoPhaseVerifyJSON(fPub, nex.TwoPhaseFreezeSignDomain, tpFreezeSignPayload{
		AccordID:         f.AccordID,
		SpecDigest:       f.SpecDigest,
		FreezeAuthority:  f.FreezeAuthority,
		ProposalCount:    f.ProposalCount,
		FreezeTimestamp:  f.FreezeTimestamp,
		CommitmentDigest: f.CommitmentDigest,
	}, f.Signature); err != nil {
		return nil, err
	}
	if st.Bundle.Freeze != nil {
		if st.Bundle.Freeze.CommitmentDigest == f.CommitmentDigest && bytes.Equal(st.Bundle.Freeze.Signature, f.Signature) {
			ack := AckPayload{ProtocolID: env.ProtocolID, CommandHash: env.CommandHash, ReceiptHead: f.CommitmentDigest, Phase: string(st.Phase)}
			_, _ = s.markV3PeerAckLocked(env.ProtocolID, env.Sender.ID(), ack)
			return s.signAckEnvelopeLocked(ack)
		}
		return nil, nex.ErrTwoPhaseFreezeMismatch
	}
	fc := f
	st.Bundle.Freeze = &fc
	st.Phase = nex.TwoPhaseSealedVoting
	if err := s.saveTwoPhaseStateLocked(st); err != nil {
		return nil, err
	}
	// The pre-freeze cache can no longer represent the persisted state.
	delete(s.twoPhaseLive, spec.AccordID)
	ack := AckPayload{ProtocolID: env.ProtocolID, CommandHash: env.CommandHash, ReceiptHead: f.CommitmentDigest, Phase: string(st.Phase)}
	_, _ = s.markV3PeerAckLocked(env.ProtocolID, env.Sender.ID(), ack)
	return s.signAckEnvelopeLocked(ack)
}

func isBinaryNXORProofBytes(proof []byte) bool {
	return len(proof) > len(v3NXORBinaryMagic) && string(proof[:len(v3NXORBinaryMagic)]) == v3NXORBinaryMagic
}

func (s *Session) applyVerifiedBallotLocked(st *TwoPhaseAccordState, ballot nex.TwoPhaseSealedBallot) error {
	if st.Bundle.Freeze == nil || st.Phase != nex.TwoPhaseSealedVoting {
		return nex.ErrTwoPhasePhase
	}
	spec := st.Bundle.Spec
	freeze := *st.Bundle.Freeze
	for _, existing := range st.Bundle.Ballots {
		if existing.VoterID == ballot.VoterID {
			if existing.CastAt == ballot.CastAt && bytes.Equal(existing.Signature, ballot.Signature) {
				return nil
			}
			return nex.ErrTwoPhaseEquivocation
		}
	}
	specDigestBytes, err := spec.SpecDigest()
	if err != nil {
		return err
	}
	expectedCtx := nex.TwoPhaseBallotContextDigest(spec.AccordID, specDigestBytes, freeze.CommitmentDigest)
	if ballot.AccordID != spec.AccordID || ballot.CastAt <= 0 || ballot.CastAt < freeze.FreezeTimestamp || !isValid64Hex(ballot.Ballot.RationaleHash) {
		return nex.ErrTwoPhaseBallot
	}
	if ballot.SpecDigest != st.SpecDigest || ballot.FreezeCommitmentDigest != freeze.CommitmentDigest || ballot.ContextDigest != expectedCtx {
		return nex.ErrTwoPhaseFreezeMismatch
	}
	if !twoPhaseVoterAllowed(spec, ballot.VoterID) {
		return nex.ErrTwoPhaseAuthority
	}
	vPub, ok := twoPhaseParticipant(spec, ballot.VoterID)
	if !ok {
		return nex.ErrTwoPhaseAuthority
	}
	if err := twoPhaseVerifyJSON(vPub, nex.TwoPhaseBallotSignDomain, tpBallotSignPayload{
		AccordID:               ballot.AccordID,
		SpecDigest:             ballot.SpecDigest,
		FreezeCommitmentDigest: ballot.FreezeCommitmentDigest,
		ContextDigest:          ballot.ContextDigest,
		VoterID:                ballot.VoterID,
		Ballot:                 ballot.Ballot,
		CastAt:                 ballot.CastAt,
	}, ballot.Signature); err != nil {
		return err
	}
	if len(ballot.Ballot.Options) != len(freeze.Options) {
		return nex.ErrTwoPhaseFreezeMismatch
	}
	for i, opt := range freeze.Options {
		ob := ballot.Ballot.Options[i]
		if ob.OptionID != opt.ID {
			return nex.ErrTwoPhaseFreezeMismatch
		}
		if len(ob.DissentRandomness) != 0 ||
			!isBinaryNXORProofBytes(ob.ApproveProof) ||
			!isBinaryNXORProofBytes(ob.DissentProof) ||
			!isBinaryNXORProofBytes(ob.ExclusiveProof) {
			return nex.ErrTwoPhaseBallot
		}
	}
	if spec.BallotMode != nex.BallotSingleChoice && len(ballot.Ballot.SingleChoiceProof) != 0 {
		return nex.ErrTwoPhaseBallot
	}
	if spec.BallotMode == nex.BallotSingleChoice && !isBinaryNXORProofBytes(ballot.Ballot.SingleChoiceProof) {
		return nex.ErrTwoPhaseBallot
	}
	if acc, liveOK := s.twoPhaseLive[spec.AccordID]; liveOK && acc.Phase() == nex.TwoPhaseSealedVoting {
		if err := acc.CastSealedBallot(ballot); err != nil {
			return err
		}
	}
	st.Bundle.Ballots = append(st.Bundle.Ballots, ballot)
	slices.SortFunc(st.Bundle.Ballots, func(a, b nex.TwoPhaseSealedBallot) int {
		return strings.Compare(a.VoterID, b.VoterID)
	})
	return nil
}

func (s *Session) incomingTwoPhaseBallotLocked(env Envelope, rawPlain []byte) ([]byte, error) {
	ballot := *env.TwoPhaseBallot
	cmdHash, err := hashV3Object(nex.TwoPhaseBallotSignDomain, ballot)
	if err != nil || cmdHash != env.CommandHash {
		return nil, adapter.ErrForeign
	}
	st, err := s.loadTwoPhaseStateLocked(env.ProtocolID)
	if err != nil {
		return nil, adapter.ErrForeign
	}
	if _, ok := twoPhaseParticipant(st.Bundle.Spec, env.Sender.ID()); !ok {
		return nil, adapter.ErrForeign
	}
	if err := s.applyVerifiedBallotLocked(&st, ballot); err != nil {
		return nil, err
	}
	if err := s.saveTwoPhaseStateLocked(st); err != nil {
		return nil, err
	}
	ack := AckPayload{ProtocolID: env.ProtocolID, CommandHash: env.CommandHash, ReceiptHead: cmdHash, Phase: string(st.Phase)}
	_, _ = s.markV3PeerAckLocked(env.ProtocolID, env.Sender.ID(), ack)
	return s.signAckEnvelopeLocked(ack)
}

func (s *Session) applyVerifiedThresholdPartialLocked(st *TwoPhaseAccordState, snap nex.TwoPhaseThresholdSnapshot, partial *nex.TwoPhaseThresholdPartialDecryption) error {
	spec := st.Bundle.Spec
	if spec.ThresholdPublicKey == nil {
		return nex.ErrTwoPhaseSpec
	}
	if st.Bundle.Freeze == nil {
		return nex.ErrTwoPhasePhase
	}
	if snap.AccordID != spec.AccordID || snap.SpecDigest != st.SpecDigest ||
		snap.FreezeCommitmentDigest != st.Bundle.Freeze.CommitmentDigest ||
		!isValid64Hex(snap.AggregateDigest) ||
		len(snap.Aggregates) != len(st.Bundle.Freeze.Options) {
		return nex.ErrTwoPhaseFreezeMismatch
	}
	if st.ThresholdSnapshot != nil && st.ThresholdSnapshot.AggregateDigest != snap.AggregateDigest {
		return nex.ErrTwoPhaseTally
	}
	if st.Phase == nex.TwoPhaseTallied {
		if partial != nil {
			for _, existing := range st.ThresholdPartials {
				if existing.AuthorityIndex == partial.AuthorityIndex &&
					existing.AuthorityActor == partial.AuthorityActor &&
					existing.AggregateDigest == partial.AggregateDigest &&
					bytes.Equal(existing.Signature, partial.Signature) {
					return nil
				}
			}
			for _, existing := range st.ThresholdPartials {
				if existing.AuthorityIndex == partial.AuthorityIndex || existing.AuthorityActor == partial.AuthorityActor {
					return nex.ErrThresholdDuplicateShare
				}
			}
			return nex.ErrTwoPhasePhase
		}
		if st.ThresholdSnapshot != nil && st.ThresholdSnapshot.AggregateDigest == snap.AggregateDigest {
			return nil
		}
		return nex.ErrTwoPhasePhase
	}
	if st.ThresholdSnapshot == nil {
		snapCopy := snap
		st.ThresholdSnapshot = &snapCopy
	}
	if partial == nil {
		return nil
	}
	if err := nex.VerifyTwoPhaseThresholdPartial(spec.ThresholdPublicKey, spec.ThresholdAuthorities, snap, *partial); err != nil {
		return err
	}
	for _, existing := range st.ThresholdPartials {
		if existing.AuthorityIndex == partial.AuthorityIndex || existing.AuthorityActor == partial.AuthorityActor {
			if existing.AuthorityIndex == partial.AuthorityIndex &&
				existing.AuthorityActor == partial.AuthorityActor &&
				existing.AggregateDigest == partial.AggregateDigest &&
				bytes.Equal(existing.Signature, partial.Signature) {
				return nil
			}
			return nex.ErrThresholdDuplicateShare
		}
	}
	st.ThresholdPartials = append(st.ThresholdPartials, *partial)
	slices.SortFunc(st.ThresholdPartials, func(a, b nex.TwoPhaseThresholdPartialDecryption) int {
		if a.AuthorityIndex < b.AuthorityIndex {
			return -1
		}
		if a.AuthorityIndex > b.AuthorityIndex {
			return 1
		}
		return 0
	})
	return nil
}

func (s *Session) incomingTwoPhaseThresholdPartialLocked(env Envelope, rawPlain []byte) ([]byte, error) {
	st, err := s.loadTwoPhaseStateLocked(env.ProtocolID)
	if err != nil {
		return nil, adapter.ErrForeign
	}
	if _, ok := twoPhaseParticipant(st.Bundle.Spec, env.Sender.ID()); !ok {
		return nil, adapter.ErrForeign
	}
	snap := *env.TwoPhaseSnap
	if env.TwoPhasePartial == nil {
		if env.CommandHash != snap.AggregateDigest {
			return nil, adapter.ErrForeign
		}
	} else {
		cmdHash, err := hashV3Object(nex.TwoPhaseThresholdPartialSignDomain, *env.TwoPhasePartial)
		if err != nil || cmdHash != env.CommandHash {
			return nil, adapter.ErrForeign
		}
	}
	if err := s.applyVerifiedThresholdPartialLocked(&st, snap, env.TwoPhasePartial); err != nil {
		return nil, err
	}
	if err := s.saveTwoPhaseStateLocked(st); err != nil {
		return nil, err
	}
	ack := AckPayload{ProtocolID: env.ProtocolID, CommandHash: env.CommandHash, ReceiptHead: env.CommandHash, Phase: string(st.Phase)}
	_, _ = s.markV3PeerAckLocked(env.ProtocolID, env.Sender.ID(), ack)
	return s.signAckEnvelopeLocked(ack)
}

func validateIncomingTallyAgainstExistingLocked(
	existing TwoPhaseAccordState,
	specDigest string,
	incomingBundle nex.TwoPhaseSealedAccordBundle,
	incomingThreshold *nex.TwoPhaseThresholdTallyResult,
	cmdHash string,
) (idempotent bool, err error) {
	if existing.SpecDigest != specDigest {
		return false, adapter.ErrForeign
	}
	if existing.Phase == nex.TwoPhaseTallied || existing.Bundle.Tally != nil || existing.ThresholdTally != nil {
		if incomingThreshold != nil {
			if existing.Bundle.Tally != nil || existing.ThresholdTally == nil || existing.ThresholdTally.TallyDigest != incomingThreshold.TallyDigest {
				return false, nex.ErrTwoPhaseTally
			}
			b1, err1 := json.Marshal(existing.ThresholdTally)
			b2, err2 := json.Marshal(incomingThreshold)
			if err1 != nil || err2 != nil || !bytes.Equal(b1, b2) {
				return false, nex.ErrTwoPhaseTally
			}
			return true, nil
		}
		if existing.ThresholdTally != nil || existing.Bundle.Tally == nil {
			return false, nex.ErrTwoPhaseTally
		}
		existingHash, herr := hashV3Object(nex.TwoPhaseTallySignDomain, existing.Bundle.Tally)
		if herr != nil || existingHash != cmdHash || !bytes.Equal(existing.Bundle.Tally.Signature, incomingBundle.Tally.Signature) {
			return false, nex.ErrTwoPhaseTally
		}
		b1, err1 := json.Marshal(existing.Bundle.Tally)
		b2, err2 := json.Marshal(incomingBundle.Tally)
		if err1 != nil || err2 != nil || !bytes.Equal(b1, b2) {
			return false, nex.ErrTwoPhaseTally
		}
		return true, nil
	}

	if existing.Bundle.Freeze != nil {
		if incomingBundle.Freeze == nil ||
			incomingBundle.Freeze.CommitmentDigest != existing.Bundle.Freeze.CommitmentDigest ||
			incomingBundle.Freeze.FreezeTimestamp != existing.Bundle.Freeze.FreezeTimestamp ||
			!bytes.Equal(incomingBundle.Freeze.Signature, existing.Bundle.Freeze.Signature) {
			return false, nex.ErrTwoPhaseFreezeMismatch
		}
	}

	if len(incomingBundle.Proposals) < len(existing.Bundle.Proposals) ||
		(existing.Bundle.Freeze != nil && len(incomingBundle.Proposals) != len(existing.Bundle.Proposals)) {
		return false, nex.ErrTwoPhaseFreezeMismatch
	}
	for i, ep := range existing.Bundle.Proposals {
		ip := incomingBundle.Proposals[i]
		if ip.ProposalSeq != ep.ProposalSeq || ip.ProposerID != ep.ProposerID ||
			ip.Option.ID != ep.Option.ID || ip.ProposedAt != ep.ProposedAt ||
			!bytes.Equal(ip.Signature, ep.Signature) {
			return false, nex.ErrTwoPhaseFreezeMismatch
		}
	}

	incomingAttests := make(map[string]nex.TwoPhaseSignedAttest, len(incomingBundle.Attests))
	for _, ia := range incomingBundle.Attests {
		incomingAttests[ia.Payload.EvidenceID] = ia
	}
	for _, ea := range existing.Bundle.Attests {
		ia, ok := incomingAttests[ea.Payload.EvidenceID]
		if !ok || ia.Height != ea.Height || ia.AttesterID != ea.AttesterID || !bytes.Equal(ia.Signature, ea.Signature) {
			return false, nex.ErrAccordEvidence
		}
	}

	incomingBallots := make(map[string]nex.TwoPhaseSealedBallot, len(incomingBundle.Ballots))
	for _, ib := range incomingBundle.Ballots {
		incomingBallots[ib.VoterID] = ib
	}
	for _, eb := range existing.Bundle.Ballots {
		ib, ok := incomingBallots[eb.VoterID]
		if !ok {
			return false, nex.ErrTwoPhaseTally
		}
		if ib.CastAt != eb.CastAt || !bytes.Equal(ib.Signature, eb.Signature) {
			return false, nex.ErrTwoPhaseEquivocation
		}
	}

	if incomingThreshold == nil {
		if existing.ThresholdSnapshot != nil || len(existing.ThresholdPartials) > 0 {
			return false, nex.ErrTwoPhaseTally
		}
	} else {
		if existing.ThresholdSnapshot != nil && incomingThreshold.Snapshot.AggregateDigest != existing.ThresholdSnapshot.AggregateDigest {
			return false, nex.ErrTwoPhaseTally
		}
		incomingPartials := make(map[int]nex.TwoPhaseThresholdPartialDecryption, len(incomingThreshold.PartialDecryptions))
		for _, ip := range incomingThreshold.PartialDecryptions {
			incomingPartials[ip.AuthorityIndex] = ip
		}
		for _, ep := range existing.ThresholdPartials {
			if ip, ok := incomingPartials[ep.AuthorityIndex]; ok {
				if ip.AuthorityActor != ep.AuthorityActor || ip.AggregateDigest != ep.AggregateDigest || !bytes.Equal(ip.Signature, ep.Signature) {
					return false, nex.ErrThresholdDuplicateShare
				}
			}
		}
	}
	return false, nil
}

func (s *Session) incomingTwoPhaseTallyLocked(env Envelope, _ []byte) ([]byte, error) {
	if env.TwoPhaseThresholdBundle != nil {
		tb := *env.TwoPhaseThresholdBundle
		if err := nex.VerifyTwoPhaseThresholdAccord(tb); err != nil {
			return nil, err
		}
		if _, ok := twoPhaseParticipant(tb.Accord.Spec, s.self.ID()); !ok {
			return nil, adapter.ErrForeign
		}
		if _, ok := twoPhaseParticipant(tb.Accord.Spec, env.Sender.ID()); !ok {
			return nil, adapter.ErrForeign
		}
		if tb.ThresholdTally == nil || env.CommandHash != tb.ThresholdTally.TallyDigest {
			return nil, adapter.ErrForeign
		}
		specDigestBytes, err := tb.Accord.Spec.SpecDigest()
		if err != nil {
			return nil, err
		}
		specDigest := hex.EncodeToString(specDigestBytes[:])
		existing, lerr := s.loadTwoPhaseStateLocked(tb.Accord.Spec.AccordID)
		if lerr != nil && !errors.Is(lerr, nex.ErrNotFound) {
			return nil, lerr
		}
		idempotent := false
		if lerr == nil {
			idempotent, err = validateIncomingTallyAgainstExistingLocked(existing, specDigest, tb.Accord, tb.ThresholdTally, env.CommandHash)
			if err != nil {
				return nil, err
			}
		}
		if !idempotent {
			snap := tb.ThresholdTally.Snapshot
			st := TwoPhaseAccordState{
				SpecDigest:        specDigest,
				Phase:             nex.TwoPhaseTallied,
				Bundle:            tb.Accord,
				ThresholdSnapshot: &snap,
				ThresholdPartials: tb.ThresholdTally.PartialDecryptions,
				ThresholdTally:    tb.ThresholdTally,
			}
			if err := s.saveTwoPhaseStateLocked(st); err != nil {
				return nil, err
			}
			delete(s.twoPhaseLive, tb.Accord.Spec.AccordID)
		}
		ack := AckPayload{ProtocolID: env.ProtocolID, CommandHash: env.CommandHash, ReceiptHead: env.CommandHash, Phase: string(nex.TwoPhaseTallied)}
		_, _ = s.markV3PeerAckLocked(env.ProtocolID, env.Sender.ID(), ack)
		return s.signAckEnvelopeLocked(ack)
	}

	b := *env.TwoPhaseBundle
	if err := nex.VerifyTwoPhaseSealedAccord(b); err != nil {
		return nil, err
	}
	if _, ok := twoPhaseParticipant(b.Spec, s.self.ID()); !ok {
		return nil, adapter.ErrForeign
	}
	if _, ok := twoPhaseParticipant(b.Spec, env.Sender.ID()); !ok {
		return nil, adapter.ErrForeign
	}
	cmdHash, err := hashV3Object(nex.TwoPhaseTallySignDomain, b.Tally)
	if err != nil || cmdHash != env.CommandHash {
		return nil, adapter.ErrForeign
	}
	specDigestBytes, err := b.Spec.SpecDigest()
	if err != nil {
		return nil, err
	}
	specDigest := hex.EncodeToString(specDigestBytes[:])
	existing, lerr := s.loadTwoPhaseStateLocked(b.Spec.AccordID)
	if lerr != nil && !errors.Is(lerr, nex.ErrNotFound) {
		return nil, lerr
	}
	idempotent := false
	if lerr == nil {
		idempotent, err = validateIncomingTallyAgainstExistingLocked(existing, specDigest, b, nil, env.CommandHash)
		if err != nil {
			return nil, err
		}
	}
	if !idempotent {
		st := TwoPhaseAccordState{
			SpecDigest: specDigest,
			Phase:      nex.TwoPhaseTallied,
			Bundle:     b,
		}
		if err := s.saveTwoPhaseStateLocked(st); err != nil {
			return nil, err
		}
		delete(s.twoPhaseLive, b.Spec.AccordID)
	}
	ack := AckPayload{ProtocolID: env.ProtocolID, CommandHash: env.CommandHash, ReceiptHead: env.CommandHash, Phase: string(nex.TwoPhaseTallied)}
	_, _ = s.markV3PeerAckLocked(env.ProtocolID, env.Sender.ID(), ack)
	return s.signAckEnvelopeLocked(ack)
}

func (s *Session) incomingCausalSoDLocked(env Envelope, _ []byte) ([]byte, error) {
	if err := adapterID(env.ProtocolID); err != nil {
		return nil, adapter.ErrForeign
	}
	bundle := *env.CausalSoD
	if err := nex.VerifyCausalSoDProof(bundle); err != nil {
		return nil, err
	}
	digest, err := hashV3Object("comlink-causal-sod/v3", bundle)
	if err != nil || digest != env.CommandHash {
		return nil, adapter.ErrForeign
	}
	if existing, lerr := s.loadCausalSoDLocked(env.ProtocolID); lerr == nil {
		if existing.Digest != digest {
			return nil, adapter.ErrConflict
		}
		return s.signAckEnvelopeLocked(AckPayload{
			ProtocolID:  env.ProtocolID,
			CommandHash: env.CommandHash,
			ReceiptHead: digest,
			Phase:       "causal_sod_verified",
		})
	} else if !errors.Is(lerr, nex.ErrNotFound) {
		return nil, lerr
	}
	rec := VerifiedCausalSoDRecord{
		ProofID:    env.ProtocolID,
		Digest:     digest,
		VerifiedAt: time.Now().Unix(),
		StageCount: len(bundle.Stages),
		ActorCount: len(bundle.Actors),
		Bundle:     bundle,
	}
	rawRec, err := json.Marshal(rec)
	if err != nil {
		return nil, err
	}
	if err := s.v3.Write("causalsod_"+env.ProtocolID, rawRec); err != nil {
		return nil, err
	}
	if err := s.addV3IndexLocked(v3CausalSoDListKey, env.ProtocolID); err != nil {
		return nil, err
	}
	return s.signAckEnvelopeLocked(AckPayload{
		ProtocolID:  env.ProtocolID,
		CommandHash: env.CommandHash,
		ReceiptHead: digest,
		Phase:       "causal_sod_verified",
	})
}

func (s *Session) incomingStreamingReportLocked(env Envelope, _ []byte) ([]byte, error) {
	if err := adapterID(env.ProtocolID); err != nil {
		return nil, adapter.ErrForeign
	}
	report := *env.StreamingReport
	workerPub := *env.WorkerPub
	if err := nex.VerifyStreamingWorkReportStrict(workerPub, &report); err != nil {
		return nil, err
	}
	if report.SealedRootDigest != env.CommandHash {
		return nil, adapter.ErrForeign
	}
	if existing, lerr := s.loadStreamingReportLocked(report.TaskID); lerr == nil {
		if existing.SealedRootDigest != report.SealedRootDigest {
			return nil, adapter.ErrConflict
		}
		return s.signAckEnvelopeLocked(AckPayload{
			ProtocolID:  report.TaskID,
			CommandHash: report.SealedRootDigest,
			ReceiptHead: report.SealedRootDigest,
			Phase:       "streaming_report_verified",
		})
	} else if !errors.Is(lerr, nex.ErrNotFound) {
		return nil, lerr
	}
	rec := VerifiedStreamingReportRecord{
		TaskID:           report.TaskID,
		Generation:       report.Generation,
		WorkerID:         report.WorkerID,
		SealedRootDigest: report.SealedRootDigest,
		CheckpointCount:  len(report.Checkpoints),
		FinalSummary:     report.FinalSummary,
		VerifiedAt:       time.Now().Unix(),
		WorkerPub:        workerPub,
		Report:           report,
	}
	rawRec, err := json.Marshal(rec)
	if err != nil {
		return nil, err
	}
	if err := s.v3.Write("streaming_"+report.TaskID, rawRec); err != nil {
		return nil, err
	}
	if err := s.addV3IndexLocked(v3StreamingListKey, report.TaskID); err != nil {
		return nil, err
	}
	return s.signAckEnvelopeLocked(AckPayload{
		ProtocolID:  report.TaskID,
		CommandHash: report.SealedRootDigest,
		ReceiptHead: report.SealedRootDigest,
		Phase:       "streaming_report_verified",
	})
}
