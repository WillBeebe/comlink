package nexumtools_test

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/WillBeebe/comlink/handset"
	"github.com/WillBeebe/nexum/v3/adapter"
	"github.com/WillBeebe/nexum/v3/circuit"
	"github.com/WillBeebe/nexum/v3/nex"
	"github.com/WillBeebe/nexum/v3/session"
)

const (
	goldenFixtureDir  = "testdata/golden_v1"
	goldenTenantAlice = "golden-tenant-alice"
	goldenTenantBob   = "golden-tenant-bob"
	goldenTenantChunk = "golden-tenant-chunk"
)

type goldenManifest struct {
	ProtocolP1ID      string            `json:"protocol_p1_id"`
	ProtocolP1Head    string            `json:"protocol_p1_head"`
	ProtocolP2ID      string            `json:"protocol_p2_id"`
	ProtocolP2Head    string            `json:"protocol_p2_head"`
	AccordID          string            `json:"accord_id"`
	AccordHead        string            `json:"accord_head"`
	CausalSoDID       string            `json:"causal_sod_id"`
	CausalSoDDigest   string            `json:"causal_sod_digest"`
	StreamingTaskID   string            `json:"streaming_task_id"`
	StreamingRoot     string            `json:"streaming_root"`
	ChunkedTaskID     string            `json:"chunked_task_id"`
	ChunkedRoot       string            `json:"chunked_root"`
	ChunkedRawLen     int               `json:"chunked_raw_len"`
	ChunkedRawSHA256  string            `json:"chunked_raw_sha256"`
	ChunkCount        int               `json:"chunk_count"`
	EnvelopesSHA256   map[string]string `json:"envelopes_sha256"`
	StoreSubdirs      []string          `json:"store_subdirs"`
	ExpectedPendingV3 string            `json:"expected_pending_v3"`
}

type goldenArtifacts struct {
	manifest  goldenManifest
	envelopes map[string][]byte
	chunked   []byte
	storeRoot string
}

func goldenTestIdentity(t *testing.T, label string) (nex.Identity, nex.Public) {
	t.Helper()
	signSeed := sha256.Sum256([]byte("comlink/golden-v1/" + label + "/signing"))
	encSeed := sha256.Sum256([]byte("comlink/golden-v1/" + label + "/encryption"))
	encKey, err := ecdh.X25519().NewPrivateKey(encSeed[:])
	if err != nil {
		t.Fatalf("NewPrivateKey(%s): %v", label, err)
	}
	id := nex.Identity{
		Signing:    ed25519.NewKeyFromSeed(signSeed[:]),
		Encryption: encKey.Bytes(),
	}
	pub, err := id.Public()
	if err != nil {
		t.Fatalf("Public(%s): %v", label, err)
	}
	return id, pub
}

func goldenStorageKey(label string) []byte {
	sum := sha256.Sum256([]byte("comlink/golden-v1/storage-key/" + label))
	return sum[:]
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func openGoldenSession(t *testing.T, dir, keyLabel, tenant string, id nex.Identity, heightFn func() uint64) (*session.Session, string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	profile := filepath.Join(dir, "profile")
	if err := os.WriteFile(profile+".agreement-key", goldenStorageKey(keyLabel), 0600); err != nil {
		t.Fatal(err)
	}
	sess, err := session.Open(profile, id, tenant)
	if err != nil {
		t.Fatalf("Open(%s): %v", profile, err)
	}
	if heightFn != nil {
		sess.SetHeight(heightFn)
	}
	return sess, profile
}

func generateGoldenV1(t *testing.T) goldenArtifacts {
	t.Helper()
	aliceID, alicePub := goldenTestIdentity(t, "alice")
	bobID, bobPub := goldenTestIdentity(t, "bob")
	_, revPub := goldenTestIdentity(t, "reviewer")
	_, decPub := goldenTestIdentity(t, "decider")

	var height uint64 = 1
	getHeight := func() uint64 { return height }

	workDir := t.TempDir()
	aliceDir := filepath.Join(workDir, "alice-store")
	alice, _ := openGoldenSession(t, aliceDir, "alice", goldenTenantAlice, aliceID, getHeight)
	bob, _ := openGoldenSession(t, filepath.Join(workDir, "bob-store"), "bob", goldenTenantBob, bobID, getHeight)
	chunkSender, _ := openGoldenSession(t, filepath.Join(workDir, "chunk-store"), "chunk", goldenTenantChunk, aliceID, getHeight)

	envs := map[string][]byte{}
	mustAck := func(name string, to *session.Session, raw []byte, from nex.Public) []byte {
		t.Helper()
		ack, isAck, err := to.IncomingWithAck(raw, from)
		if err != nil || isAck || len(ack) == 0 {
			t.Fatalf("%s: IncomingWithAck isAck=%v len=%d err=%v", name, isAck, len(ack), err)
		}
		return ack
	}
	mustFeedAck := func(name string, to *session.Session, ack []byte, from nex.Public) {
		t.Helper()
		if _, isAck, err := to.IncomingWithAck(ack, from); err != nil || !isAck {
			t.Fatalf("%s: IncomingWithAck(ack) isAck=%v err=%v", name, isAck, err)
		}
	}

	// 1. Native V3 Protocol p1: open -> report -> finalize (fully converged in Alice's store).
	p1OpenResp, p1Open, err := alice.OpenAgreement(bobPub, "golden v3 settled", "golden-v3-p1-nonce")
	if err != nil {
		t.Fatal(err)
	}
	p1OpenAck := mustAck("p1-open", bob, p1Open, alicePub)
	mustFeedAck("p1-open-ack", alice, p1OpenAck, bobPub)

	p1Body := []byte("golden settled v3 artifact")
	p1Ref := nex.ArtifactRef{
		Digest:    sha256Hex(p1Body),
		Size:      uint64(len(p1Body)),
		MediaType: "text/plain",
	}
	_, p1Report, send, err := bob.Apply(session.ApplyInput{
		ProtocolID:  p1OpenResp.AgreementID,
		Request:     "p1-bob-report",
		Action:      "report",
		Destination: goldenTenantAlice,
		ModelFamily: "gemini",
		Summary:     "golden p1 deliverable",
		Artifacts:   []nex.NamedArtifact{{Name: "answer", Ref: p1Ref}},
	})
	if err != nil || !send {
		t.Fatalf("p1 report: send=%v err=%v", send, err)
	}
	p1ReportAck := mustAck("p1-report", alice, p1Report, bobPub)
	mustFeedAck("p1-report-ack", bob, p1ReportAck, alicePub)

	_, p1Fin, send, err := alice.Apply(session.ApplyInput{
		ProtocolID:  p1OpenResp.AgreementID,
		Request:     "p1-alice-finalize",
		Action:      "finalize",
		Destination: goldenTenantBob,
		Outcome:     nex.TaskAccepted,
		GoalID:      nex.Hash("golden-goal-1"),
		TaskID:      nex.Hash("golden-task-1"),
		Generation:  1,
		Artifacts:   []nex.NamedArtifact{{Name: "answer", Ref: p1Ref}},
	})
	if err != nil || !send {
		t.Fatalf("p1 finalize: send=%v err=%v", send, err)
	}
	p1FinAck := mustAck("p1-finalize", bob, p1Fin, alicePub)
	mustFeedAck("p1-finalize-ack", alice, p1FinAck, bobPub)
	p1View, p1Accepted, err := alice.View(p1OpenResp.AgreementID)
	if err != nil || !p1Accepted {
		t.Fatalf("p1 view=%+v accepted=%v err=%v", p1View, p1Accepted, err)
	}
	envs["proto_p1_open.env"] = p1Open
	envs["proto_p1_open_ack.env"] = p1OpenAck
	envs["proto_p1_report.env"] = p1Report
	envs["proto_p1_report_ack.env"] = p1ReportAck
	envs["proto_p1_finalize.env"] = p1Fin
	envs["proto_p1_finalize_ack.env"] = p1FinAck

	// 2. Native V3 Protocol p2: open (acked) -> report (acked) -> finalize (left pending in Alice's store; ack saved for replay check).
	height = 1
	p2OpenResp, p2Open, err := alice.OpenAgreement(bobPub, "golden v3 pending", "golden-v3-p2-nonce")
	if err != nil {
		t.Fatal(err)
	}
	p2OpenAck := mustAck("p2-open", bob, p2Open, alicePub)
	mustFeedAck("p2-open-ack", alice, p2OpenAck, bobPub)

	height = 2
	_, p2Report, send, err := bob.Apply(session.ApplyInput{
		ProtocolID:  p2OpenResp.AgreementID,
		Request:     "p2-bob-report",
		Action:      "report",
		Destination: goldenTenantAlice,
		ModelFamily: "gemini",
		Summary:     "golden p2 deliverable",
		Artifacts:   []nex.NamedArtifact{{Name: "answer", Ref: p1Ref}},
	})
	if err != nil || !send {
		t.Fatalf("p2 report: send=%v err=%v", send, err)
	}
	p2ReportAck := mustAck("p2-report", alice, p2Report, bobPub)
	mustFeedAck("p2-report-ack", bob, p2ReportAck, alicePub)

	_, p2Fin, send, err := alice.Apply(session.ApplyInput{
		ProtocolID:  p2OpenResp.AgreementID,
		Request:     "p2-alice-finalize",
		Action:      "finalize",
		Destination: goldenTenantBob,
		Outcome:     nex.TaskAccepted,
		GoalID:      nex.Hash("golden-goal-2"),
		TaskID:      nex.Hash("golden-task-2"),
		Generation:  1,
		Artifacts:   []nex.NamedArtifact{{Name: "answer", Ref: p1Ref}},
	})
	if err != nil || !send {
		t.Fatalf("p2 finalize: send=%v err=%v", send, err)
	}
	p2FinAck := mustAck("p2-finalize", bob, p2Fin, alicePub)
	// Intentionally omit feeding p2FinAck to alice so PendingPeerEnvelopes has 1 pending item on disk.
	p2View, _, err := alice.View(p2OpenResp.AgreementID)
	if err != nil {
		t.Fatal(err)
	}
	envs["proto_p2_open.env"] = p2Open
	envs["proto_p2_open_ack.env"] = p2OpenAck
	envs["proto_p2_report.env"] = p2Report
	envs["proto_p2_report_ack.env"] = p2ReportAck
	envs["proto_p2_finalize.env"] = p2Fin
	envs["proto_p2_finalize_ack.env"] = p2FinAck

	// 3. Native V3 PublicAccordV3 (comlink-agreement-v3\n): open -> public ballot -> resolve -> ack.
	accID := nex.Hash("golden-accord-v3-id")
	accSpec := nex.PublicAccordV3Spec{
		WireGeneration:     nex.WireGenerationV3,
		WireSchema:         nex.WireSchemaV3,
		WireKind:           nex.WireKindAccordPublicV3,
		AccordID:           accID,
		Nonce:              "golden-accord-v3-nonce",
		Purpose:            "golden accord v3 decision",
		Scope:              "golden/accord",
		PolicyHash:         nex.Hash("golden-accord-policy"),
		Privacy:            nex.BallotPrivacyPublic,
		Participants:       []nex.Public{alicePub, bobPub},
		ResolveAuthorities: []string{alicePub.ID()},
		Voters: []nex.TwoPhaseVoter{
			{Actor: alicePub.ID(), Weight: 1},
			{Actor: bobPub.ID(), Weight: 1},
		},
		GenesisOptions: []nex.AccordOption{
			{ID: "opt-a", Title: "Option A", Priority: 1, Binding: nex.OptionBinding{Kind: nex.BindingDisposition, Disposition: nex.DispositionContinue, ActionHash: nex.Hash("act-a"), ParametersHash: nex.Hash("par-a")}},
			{ID: "opt-b", Title: "Option B", Priority: 2, Binding: nex.OptionBinding{Kind: nex.BindingDisposition, Disposition: nex.DispositionHold, ActionHash: nex.Hash("act-b"), ParametersHash: nex.Hash("par-b")}},
		},
		MaxOptions:             2,
		BallotMode:             nex.BallotSingleChoice,
		MinParticipationCount:  1,
		MinParticipationWeight: 1,
		MinApprovalCount:       1,
		MinApprovalWeight:      1,
		TieBreak:               nex.TieBreakDeadlock,
		VoteCloseAt:            300,
		ResolveByAt:            400,
	}
	accView0, accOpen, err := alice.OpenAccord(accSpec)
	if err != nil {
		t.Fatal(err)
	}
	accOpenAck := mustAck("accord-open", bob, accOpen, alicePub)
	mustFeedAck("accord-open-ack", alice, accOpenAck, bobPub)

	_, accVote, err := alice.CastPublicBallot(accSpec.AccordID, 1, map[string]nex.BallotPosition{"opt-a": nex.BallotApprove}, nex.Hash("golden-vote-rationale"), 5)
	if err != nil {
		t.Fatal(err)
	}
	accVoteAck := mustAck("accord-vote", bob, accVote, alicePub)
	mustFeedAck("accord-vote-ack", alice, accVoteAck, bobPub)

	accView1, accResolve, err := alice.ResolvePublicAccord(accSpec.AccordID, nex.Hash("golden-accord-resolve"), 6)
	if err != nil {
		t.Fatal(err)
	}
	accResolveAck := mustAck("accord-resolve", bob, accResolve, alicePub)
	mustFeedAck("accord-resolve-ack", alice, accResolveAck, bobPub)
	envs["accord_v3_open.env"] = accOpen
	envs["accord_v3_open_ack.env"] = accOpenAck
	envs["accord_v3_apply_vote.env"] = accVote
	envs["accord_v3_apply_vote_ack.env"] = accVoteAck
	envs["accord_v3_resolve.env"] = accResolve
	envs["accord_v3_resolve_ack.env"] = accResolveAck

	// 4. Wire v3 (comlink-agreement-v3\n): CausalSoD + StreamingWorkReport (both fully deterministic).
	sodBundle := nex.CausalSoDProofBundle{
		Actors: []nex.ActorIdentity{
			{ID: alicePub.ID(), PubKey: alicePub.Signing, ModelFamily: "family-a", ConvID: "conv-w", ForkRootConvID: "conv-w"},
			{ID: revPub.ID(), PubKey: revPub.Signing, ModelFamily: "family-b", ConvID: "conv-r", ForkRootConvID: "conv-r"},
			{ID: decPub.ID(), PubKey: decPub.Signing, ModelFamily: "family-c", ConvID: "conv-d", ForkRootConvID: "conv-d", IsCoordinator: true},
		},
		Stages: []nex.StageArtifactEvent{
			{StageID: "stage-1", Generation: 1, WorkerID: alicePub.ID(), Reviewers: []string{revPub.ID()}, Deciders: []string{decPub.ID()}, ArtifactLineageID: "lineage-1"},
		},
		Policy: nex.CausalSoDPolicy{RequireCrossFamilyAllStages: true},
	}
	sodRec, sodEnv, err := alice.VerifyAndStoreCausalSoD("golden-sod-1", sodBundle, []nex.Public{alicePub, bobPub})
	if err != nil {
		t.Fatal(err)
	}
	sodAck := mustAck("causal-sod", bob, sodEnv, alicePub)
	mustFeedAck("causal-sod-ack", alice, sodAck, bobPub)
	envs["causal_sod_v3.env"] = sodEnv
	envs["causal_sod_v3_ack.env"] = sodAck

	fixedTS := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	rep, err := nex.NewStreamingWorkReport("golden-stream-1", 1, alicePub.ID())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rep.AppendCheckpoint(aliceID, []byte("golden-checkpoint-1"), "step 1", fixedTS); err != nil {
		t.Fatal(err)
	}
	if _, err := rep.AppendCheckpoint(aliceID, []byte("golden-checkpoint-2"), "step 2", fixedTS.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	streamRoot, err := rep.SealSigned(aliceID, "golden final summary")
	if err != nil {
		t.Fatal(err)
	}
	_, streamEnv, err := alice.VerifyAndStoreStreamingReport(alicePub, *rep, []nex.Public{alicePub, bobPub})
	if err != nil {
		t.Fatal(err)
	}
	streamAck := mustAck("stream", bob, streamEnv, alicePub)
	mustFeedAck("stream-ack", alice, streamAck, bobPub)
	envs["streaming_report_v3.env"] = streamEnv
	envs["streaming_report_v3_ack.env"] = streamAck

	// 5. >60 KiB chunked envelope (stored separately from Alice's on-disk fixture to keep the store compact).
	bigPayload := make([]byte, 66*1024)
	for i := range bigPayload {
		bigPayload[i] = byte((i*37 + 13) & 0xff)
	}
	bigRep, err := nex.NewStreamingWorkReport("golden-chunked-1", 1, alicePub.ID())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bigRep.AppendCheckpoint(aliceID, bigPayload, "oversized chunked payload", fixedTS); err != nil {
		t.Fatal(err)
	}
	chunkedRoot, err := bigRep.SealSigned(aliceID, "chunked final summary")
	if err != nil {
		t.Fatal(err)
	}
	_, chunkedRaw, err := chunkSender.VerifyAndStoreStreamingReport(alicePub, *bigRep, []nex.Public{alicePub, bobPub})
	if err != nil {
		t.Fatal(err)
	}
	if len(chunkedRaw) <= handset.SinglePacketMaxBytes {
		t.Fatalf("chunkedRaw len = %d, want > %d", len(chunkedRaw), handset.SinglePacketMaxBytes)
	}
	frames, err := handset.SplitForWire(chunkedRaw)
	if err != nil {
		t.Fatal(err)
	}
	if len(frames) < 3 {
		t.Fatalf("len(frames) = %d, want >= 3", len(frames))
	}
	for i, f := range frames {
		if len(f) > circuit.MaxText {
			t.Fatalf("chunk %d len = %d exceeds circuit.MaxText %d", i, len(f), circuit.MaxText)
		}
		envs[goldenChunkName(i)] = f
	}
	chunkedAck := mustAck("chunked", bob, chunkedRaw, alicePub)
	envs["chunked_v3_ack.env"] = chunkedAck

	hashes := make(map[string]string, len(envs))
	for k, v := range envs {
		hashes[k] = sha256Hex(v)
	}

	manifest := goldenManifest{
		ProtocolP1ID:      p1OpenResp.AgreementID,
		ProtocolP1Head:    p1View.TerminalHead,
		ProtocolP2ID:      p2OpenResp.AgreementID,
		ProtocolP2Head:    p2View.TerminalHead,
		AccordID:          accView0.Spec.AccordID,
		AccordHead:        accView1.Head,
		CausalSoDID:       sodRec.ProofID,
		CausalSoDDigest:   sodRec.Digest,
		StreamingTaskID:   "golden-stream-1",
		StreamingRoot:     streamRoot,
		ChunkedTaskID:     "golden-chunked-1",
		ChunkedRoot:       chunkedRoot,
		ChunkedRawLen:     len(chunkedRaw),
		ChunkedRawSHA256:  sha256Hex(chunkedRaw),
		ChunkCount:        len(frames),
		EnvelopesSHA256:   hashes,
		StoreSubdirs:      []string{"profile.accords", "profile.agreements", "profile.handoffs", "profile.outbox", "profile.peersync", "profile.v3"},
		ExpectedPendingV3: "proto_p2_finalize.env",
	}
	return goldenArtifacts{
		manifest:  manifest,
		envelopes: envs,
		chunked:   chunkedRaw,
		storeRoot: aliceDir,
	}
}

func goldenChunkName(i int) string {
	return fmt.Sprintf("chunked_v3_chunk_%d.env", i)
}

func copyTree(t *testing.T, src, dst string, dirMode, fileMode fs.FileMode) {
	t.Helper()
	err := filepath.WalkDir(src, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			if err := os.MkdirAll(target, dirMode); err != nil {
				return err
			}
			return os.Chmod(target, dirMode)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if err := os.WriteFile(target, raw, fileMode); err != nil {
			return err
		}
		return os.Chmod(target, fileMode)
	})
	if err != nil {
		t.Fatalf("copyTree(%s -> %s): %v", src, dst, err)
	}
}

func TestGoldenV1EnvelopesAndStore(t *testing.T) {
	gen := generateGoldenV1(t)

	if os.Getenv("COMLINK_UPDATE_GOLDEN") == "1" {
		if err := os.RemoveAll(goldenFixtureDir); err != nil {
			t.Fatal(err)
		}
		envDir := filepath.Join(goldenFixtureDir, "envelopes")
		if err := os.MkdirAll(envDir, 0755); err != nil {
			t.Fatal(err)
		}
		for name, raw := range gen.envelopes {
			if err := os.WriteFile(filepath.Join(envDir, name), raw, 0644); err != nil {
				t.Fatal(err)
			}
		}
		storeDst := filepath.Join(goldenFixtureDir, "store")
		if err := os.MkdirAll(storeDst, 0755); err != nil {
			t.Fatal(err)
		}
		for _, sub := range gen.manifest.StoreSubdirs {
			copyTree(t, filepath.Join(gen.storeRoot, sub), filepath.Join(storeDst, sub), 0755, 0644)
		}
		mRaw, err := json.MarshalIndent(gen.manifest, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		mRaw = append(mRaw, '\n')
		if err := os.WriteFile(filepath.Join(goldenFixtureDir, "manifest.json"), mRaw, 0644); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Load committed manifest and verify deterministic IDs/digests/hashes.
	mRaw, err := os.ReadFile(filepath.Join(goldenFixtureDir, "manifest.json"))
	if err != nil {
		t.Fatalf("read manifest.json (run with COMLINK_UPDATE_GOLDEN=1 to regenerate): %v", err)
	}
	var want goldenManifest
	if err := json.Unmarshal(mRaw, &want); err != nil {
		t.Fatalf("unmarshal manifest.json: %v", err)
	}
	wantJSON, _ := json.Marshal(want)
	genJSON, _ := json.Marshal(gen.manifest)
	if !bytes.Equal(wantJSON, genJSON) {
		t.Fatalf("golden manifest drifted:\ncommitted: %s\ngenerated: %s", wantJSON, genJSON)
	}

	// 2. Verify every committed golden envelope matches byte-for-byte with freshly generated output.
	envDir := filepath.Join(goldenFixtureDir, "envelopes")
	entries, err := os.ReadDir(envDir)
	if err != nil {
		t.Fatalf("ReadDir(%s): %v", envDir, err)
	}
	var diskNames, genNames []string
	for _, ent := range entries {
		if !ent.IsDir() {
			diskNames = append(diskNames, ent.Name())
		}
	}
	for name := range gen.envelopes {
		genNames = append(genNames, name)
	}
	slices.Sort(diskNames)
	slices.Sort(genNames)
	if !slices.Equal(diskNames, genNames) {
		t.Fatalf("golden envelope file set mismatch:\n on disk: %v\nexpected: %v", diskNames, genNames)
	}

	committed := make(map[string][]byte, len(diskNames))
	for _, name := range diskNames {
		raw, err := os.ReadFile(filepath.Join(envDir, name))
		if err != nil {
			t.Fatal(err)
		}
		if sha256Hex(raw) != want.EnvelopesSHA256[name] {
			t.Fatalf("%s sha256 = %s, want %s", name, sha256Hex(raw), want.EnvelopesSHA256[name])
		}
		if !bytes.Equal(raw, gen.envelopes[name]) {
			t.Fatalf("%s bytes drifted from deterministic generation", name)
		}
		committed[name] = raw
	}

	// 3. Verify wire prefixes & replay every committed golden envelope into fresh peer sessions.
	prefixChecks := map[string]string{
		"proto_p1_open.env":        "comlink-agreement-v3\n",
		"proto_p1_open_ack.env":    "comlink-agreement-v3\n",
		"proto_p1_report.env":      "comlink-agreement-v3\n",
		"proto_p1_finalize.env":    "comlink-agreement-v3\n",
		"proto_p2_open.env":        "comlink-agreement-v3\n",
		"proto_p2_report.env":      "comlink-agreement-v3\n",
		"proto_p2_finalize.env":    "comlink-agreement-v3\n",
		"accord_v3_open.env":       "comlink-agreement-v3\n",
		"accord_v3_apply_vote.env": "comlink-agreement-v3\n",
		"accord_v3_resolve.env":    "comlink-agreement-v3\n",
		"causal_sod_v3.env":        "comlink-agreement-v3\n",
		"streaming_report_v3.env":  "comlink-agreement-v3\n",
	}
	for name, pref := range prefixChecks {
		if !bytes.HasPrefix(committed[name], []byte(pref)) {
			t.Fatalf("%s missing prefix %q", name, pref)
		}
		if !session.IsEnvelope(committed[name]) {
			t.Fatalf("session.IsEnvelope(%s) = false, want true", name)
		}
	}

	aliceID, alicePub := goldenTestIdentity(t, "alice")
	bobID, bobPub := goldenTestIdentity(t, "bob")
	var replayHeight uint64 = 1
	bob, _ := openGoldenSession(t, filepath.Join(t.TempDir(), "bob-replay"), "bob", goldenTenantBob, bobID, func() uint64 { return replayHeight })
	aliceReplay, _ := openGoldenSession(t, filepath.Join(t.TempDir(), "alice-replay"), "alice-replay", goldenTenantAlice, aliceID, func() uint64 { return replayHeight })

	replay := func(envName, ackName string) {
		t.Helper()
		ack, isAck, err := bob.IncomingWithAck(committed[envName], alicePub)
		if err != nil || isAck {
			t.Fatalf("bob.IncomingWithAck(%s): isAck=%v err=%v", envName, isAck, err)
		}
		if !bytes.Equal(ack, committed[ackName]) {
			t.Fatalf("ack for %s drifted from golden %s", envName, ackName)
		}
	}
	replayToAlice := func(envName, ackName string) {
		t.Helper()
		ack, isAck, err := aliceReplay.IncomingWithAck(committed[envName], bobPub)
		if err != nil || isAck {
			t.Fatalf("alice.IncomingWithAck(%s): isAck=%v err=%v", envName, isAck, err)
		}
		if !bytes.Equal(ack, committed[ackName]) {
			t.Fatalf("ack for %s drifted from golden %s", envName, ackName)
		}
	}
	p1Body := []byte("golden settled v3 artifact")
	p1Ref := nex.ArtifactRef{
		Digest:    sha256Hex(p1Body),
		Size:      uint64(len(p1Body)),
		MediaType: "text/plain",
	}

	replay("proto_p1_open.env", "proto_p1_open_ack.env")
	if _, openEnv, err := aliceReplay.OpenAgreement(bobPub, "golden v3 settled", "golden-v3-p1-nonce"); err != nil || !bytes.Equal(openEnv, committed["proto_p1_open.env"]) {
		t.Fatalf("aliceReplay OpenAgreement(p1) drift err=%v", err)
	}
	if _, isAck, err := aliceReplay.IncomingWithAck(committed["proto_p1_open_ack.env"], bobPub); err != nil || !isAck {
		t.Fatalf("aliceReplay p1 open ack err=%v", err)
	}
	_, repEnv1, send, err := bob.Apply(session.ApplyInput{
		ProtocolID:  want.ProtocolP1ID,
		Request:     "p1-bob-report",
		Action:      "report",
		Destination: goldenTenantAlice,
		ModelFamily: "gemini",
		Summary:     "golden p1 deliverable",
		Artifacts:   []nex.NamedArtifact{{Name: "answer", Ref: p1Ref}},
	})
	if err != nil || !send || !bytes.Equal(repEnv1, committed["proto_p1_report.env"]) {
		t.Fatalf("bob replay p1 report drifted send=%v err=%v", send, err)
	}
	replayToAlice("proto_p1_report.env", "proto_p1_report_ack.env")
	if _, isAck, err := bob.IncomingWithAck(committed["proto_p1_report_ack.env"], alicePub); err != nil || !isAck {
		t.Fatalf("bob p1 report ack err=%v", err)
	}
	replay("proto_p1_finalize.env", "proto_p1_finalize_ack.env")

	replay("proto_p2_open.env", "proto_p2_open_ack.env")
	if _, openEnv, err := aliceReplay.OpenAgreement(bobPub, "golden v3 pending", "golden-v3-p2-nonce"); err != nil || !bytes.Equal(openEnv, committed["proto_p2_open.env"]) {
		t.Fatalf("aliceReplay OpenAgreement(p2) drift err=%v", err)
	}
	if _, isAck, err := aliceReplay.IncomingWithAck(committed["proto_p2_open_ack.env"], bobPub); err != nil || !isAck {
		t.Fatalf("aliceReplay p2 open ack err=%v", err)
	}
	replayHeight = 2
	_, repEnv2, send, err := bob.Apply(session.ApplyInput{
		ProtocolID:  want.ProtocolP2ID,
		Request:     "p2-bob-report",
		Action:      "report",
		Destination: goldenTenantAlice,
		ModelFamily: "gemini",
		Summary:     "golden p2 deliverable",
		Artifacts:   []nex.NamedArtifact{{Name: "answer", Ref: p1Ref}},
	})
	if err != nil || !send || !bytes.Equal(repEnv2, committed["proto_p2_report.env"]) {
		t.Fatalf("bob replay p2 report drifted send=%v err=%v", send, err)
	}
	replayToAlice("proto_p2_report.env", "proto_p2_report_ack.env")
	if _, isAck, err := bob.IncomingWithAck(committed["proto_p2_report_ack.env"], alicePub); err != nil || !isAck {
		t.Fatalf("bob p2 report ack err=%v", err)
	}
	replay("proto_p2_finalize.env", "proto_p2_finalize_ack.env")

	replay("accord_v3_open.env", "accord_v3_open_ack.env")
	replay("accord_v3_apply_vote.env", "accord_v3_apply_vote_ack.env")
	replay("accord_v3_resolve.env", "accord_v3_resolve_ack.env")
	replay("causal_sod_v3.env", "causal_sod_v3_ack.env")
	replay("streaming_report_v3.env", "streaming_report_v3_ack.env")

	// Reassemble committed >60 KiB chunked envelope out of order (with one duplicate).
	asm := handset.NewChunkAssembler()
	order := make([]int, 0, want.ChunkCount+1)
	for i := want.ChunkCount - 1; i >= 1; i-- {
		order = append(order, i)
	}
	order = append(order, want.ChunkCount-1, 0)
	var reassembled []byte
	for idx, ci := range order {
		raw := committed[goldenChunkName(ci)]
		if !handset.IsChunk(raw) {
			t.Fatalf("chunk %d missing %q prefix", ci, handset.ChunkMagic)
		}
		out, done, err := asm.Feed(raw)
		if err != nil {
			t.Fatalf("Feed(chunk %d): %v", ci, err)
		}
		if idx < len(order)-1 {
			if done || out != nil {
				t.Fatalf("Feed(chunk %d) completed prematurely", ci)
			}
		} else {
			if !done {
				t.Fatal("final chunk did not complete reassembly")
			}
			reassembled = out
		}
	}
	if len(reassembled) <= handset.SinglePacketMaxBytes || len(reassembled) != want.ChunkedRawLen || sha256Hex(reassembled) != want.ChunkedRawSHA256 {
		t.Fatalf("reassembled chunked envelope mismatch: len=%d sha=%s", len(reassembled), sha256Hex(reassembled))
	}
	chunkAck, isAck, err := bob.IncomingWithAck(reassembled, alicePub)
	if err != nil || isAck || !bytes.Equal(chunkAck, committed["chunked_v3_ack.env"]) {
		t.Fatalf("chunked IncomingWithAck: isAck=%v err=%v", isAck, err)
	}
	gotChunked, err := bob.GetStreamingReport(want.ChunkedTaskID)
	if err != nil || gotChunked.SealedRootDigest != want.ChunkedRoot {
		t.Fatalf("bob.GetStreamingReport(chunked): root=%q err=%v", gotChunked.SealedRootDigest, err)
	}

	// 4. Verify committed on-disk store fixture contains non-empty *.agreements, *.outbox, *.peersync,
	//    *.accords, *.handoffs, *.v3 and contains no raw secret key file.
	storeSrc := filepath.Join(goldenFixtureDir, "store")
	if _, err := os.Stat(filepath.Join(storeSrc, "profile.agreement-key")); !os.IsNotExist(err) {
		t.Fatalf("golden store fixture must not commit profile.agreement-key")
	}
	for _, sub := range want.StoreSubdirs {
		ents, err := os.ReadDir(filepath.Join(storeSrc, sub))
		if err != nil || len(ents) == 0 {
			t.Fatalf("golden store subdir %s missing or empty: len=%d err=%v", sub, len(ents), err)
		}
	}

	// Copy store fixture into a private 0700/0600 temp dir and open with Open().
	storeWork := filepath.Join(t.TempDir(), "alice-reopen")
	copyTree(t, storeSrc, storeWork, 0700, 0600)
	var aliceHeight uint64 = 10
	alice, aliceProfile := openGoldenSession(t, storeWork, "alice", goldenTenantAlice, aliceID, func() uint64 { return aliceHeight })

	p1View, p1Accepted, err := alice.View(want.ProtocolP1ID)
	if err != nil || !p1Accepted || p1View.TerminalHead != want.ProtocolP1Head || p1View.ProtocolPhase != "complete" {
		t.Fatalf("reopened p1 view = %+v accepted=%v err=%v", p1View, p1Accepted, err)
	}
	p1Conv, err := alice.PeerConvergence(want.ProtocolP1ID)
	if err != nil || !p1Conv[bobPub.ID()].Converged {
		t.Fatalf("reopened p1 convergence = %+v err=%v", p1Conv, err)
	}

	p2View, p2Accepted, err := alice.View(want.ProtocolP2ID)
	if err != nil || !p2Accepted || p2View.TerminalHead != want.ProtocolP2Head || p2View.ProtocolPhase != "complete" {
		t.Fatalf("reopened p2 view = %+v accepted=%v err=%v", p2View, p2Accepted, err)
	}
	p2Bundle, err := alice.ExportBundle(want.ProtocolP2ID)
	if err != nil || p2Bundle.Spec.Version != nex.ProtocolVersionV3 {
		t.Fatalf("reopened p2 bundle version = %d err=%v", p2Bundle.Spec.Version, err)
	}
	p2Conv, err := alice.PeerConvergence(want.ProtocolP2ID)
	if err != nil || p2Conv[bobPub.ID()].Converged || p2Conv[bobPub.ID()].PendingSteps != 1 {
		t.Fatalf("reopened p2 convergence = %+v err=%v", p2Conv, err)
	}
	pending, err := alice.PendingPeerEnvelopes(bobPub.ID(), "")
	if err != nil || len(pending) != 1 || !bytes.Equal(pending[0], committed[want.ExpectedPendingV3]) {
		t.Fatalf("PendingPeerEnvelopes len=%d err=%v", len(pending), err)
	}
	if _, isAck, err := alice.IncomingWithAck(committed["proto_p2_finalize_ack.env"], bobPub); err != nil || !isAck {
		t.Fatalf("applying golden p2 finalize ack: isAck=%v err=%v", isAck, err)
	}
	p2ConvAfter, err := alice.PeerConvergence(want.ProtocolP2ID)
	if err != nil || !p2ConvAfter[bobPub.ID()].Converged {
		t.Fatalf("p2 convergence after golden ack = %+v err=%v", p2ConvAfter, err)
	}

	outbox, err := adapter.OpenOutbox(aliceProfile+".outbox", goldenStorageKey("alice"))
	if err != nil {
		t.Fatalf("OpenOutbox: %v", err)
	}
	rec, err := outbox.Get(goldenTenantAlice, "p1-alice-finalize")
	if err != nil || rec.Status != adapter.StatusResolved {
		t.Fatalf("outbox p1-alice-finalize = %+v err=%v", rec, err)
	}
	due, err := alice.Due()
	if err != nil || len(due) != 0 {
		t.Fatalf("outbox Due = %d err=%v", len(due), err)
	}

	accView, accConv, err := alice.ViewAccord(want.AccordID)
	if err != nil || accView.Head != want.AccordHead || !accConv[bobPub.ID()].Converged {
		t.Fatalf("reopened accord view=%+v conv=%+v err=%v", accView, accConv, err)
	}
	sodRec, err := alice.GetCausalSoD(want.CausalSoDID)
	if err != nil || sodRec.Digest != want.CausalSoDDigest {
		t.Fatalf("reopened CausalSoD digest=%q err=%v", sodRec.Digest, err)
	}
	streamRec, err := alice.GetStreamingReport(want.StreamingTaskID)
	if err != nil || streamRec.SealedRootDigest != want.StreamingRoot {
		t.Fatalf("reopened StreamingReport root=%q err=%v", streamRec.SealedRootDigest, err)
	}
}

func TestSessionWireGolden(t *testing.T) {
	if handset.ChunkMagic != "comlink-agree-chunk-v1\n" {
		t.Fatalf("handset.ChunkMagic = %q, want %q", handset.ChunkMagic, "comlink-agree-chunk-v1\n")
	}
	if !session.IsEnvelope([]byte("comlink-agreement-v3\n{}")) {
		t.Error("session.IsEnvelope(comlink-agreement-v3\\n{}) = false, want true")
	}
	for _, retired := range []string{"comlink-agreement-v1\n{}", "comlink-agreement-v2\n{}", "github.com/WillBeebe/comlink-agreement-v1\n{}"} {
		if session.IsEnvelope([]byte(retired)) {
			t.Errorf("session.IsEnvelope unexpectedly accepted retired/legacy prefix %q", retired)
		}
	}
	if !handset.IsChunk([]byte("comlink-agree-chunk-v1\n{}")) {
		t.Error("handset.IsChunk(comlink-agree-chunk-v1\\n{}) = false, want true")
	}

	aliceID, alicePub := goldenTestIdentity(t, "wire-alice")
	bobID, bobPub := goldenTestIdentity(t, "wire-bob")
	_, revPub := goldenTestIdentity(t, "wire-rev")
	_, decPub := goldenTestIdentity(t, "wire-dec")

	dir := t.TempDir()
	alice, err := session.Open(filepath.Join(dir, "alice"), aliceID, "wire-golden")
	if err != nil {
		t.Fatal(err)
	}
	bob, err := session.Open(filepath.Join(dir, "bob"), bobID, "wire-golden")
	if err != nil {
		t.Fatal(err)
	}

	// Retired v1/v2 prefixes must fail closed on IncomingWithAck.
	for _, retiredPrefix := range []string{"comlink-agreement-v1\n{}", "comlink-agreement-v2\n{}"} {
		if _, _, err := bob.IncomingWithAck([]byte(retiredPrefix), alicePub); !errors.Is(err, adapter.ErrForeign) {
			t.Fatalf("retired wire prefix %q err = %v, want ErrForeign", retiredPrefix, err)
		}
	}

	// Native V3 open + comlink-agreement-ack/v1 ack signature domain check.
	_, openV3, err := alice.OpenAgreement(bobPub, "pin wire", "wg-nonce-1")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(openV3, []byte("comlink-agreement-v3\n")) {
		t.Fatalf("openV3 prefix = %q, want %q", openV3[:min(len(openV3), 24)], "comlink-agreement-v3\n")
	}
	ackV3, _, err := bob.IncomingWithAck(openV3, alicePub)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(ackV3, []byte("comlink-agreement-v3\n")) {
		t.Fatalf("ackV3 prefix = %q, want %q", ackV3[:min(len(ackV3), 24)], "comlink-agreement-v3\n")
	}
	var decodedAck session.Envelope
	if err := json.Unmarshal(ackV3[len("comlink-agreement-v3\n"):], &decodedAck); err != nil || decodedAck.Ack == nil {
		t.Fatalf("unmarshal(ackV3) err=%v ack=%v", err, decodedAck.Ack)
	}
	if err := nex.Verify(bobPub, "comlink-agreement-ack/v1", *decodedAck.Ack, decodedAck.AckSignature); err != nil {
		t.Fatalf("ack signature failed canonical domain comlink-agreement-ack/v1: %v", err)
	}
	if err := nex.Verify(bobPub, "github.com/WillBeebe/comlink-agreement-ack/v1", *decodedAck.Ack, decodedAck.AckSignature); err == nil {
		t.Fatal("ack signature unexpectedly verified under legacy domain")
	}

	// Native V3 PublicAccordV3 envelope prefix.
	accSpec := nex.PublicAccordV3Spec{
		WireGeneration:     nex.WireGenerationV3,
		WireSchema:         nex.WireSchemaV3,
		WireKind:           nex.WireKindAccordPublicV3,
		AccordID:           nex.Hash("wg-acc-v3"),
		Nonce:              "wg-acc-1",
		Purpose:            "pin v3 accord wire",
		Scope:              "wire/golden",
		PolicyHash:         nex.Hash("policy"),
		Privacy:            nex.BallotPrivacyPublic,
		Participants:       []nex.Public{alicePub, bobPub},
		ResolveAuthorities: []string{alicePub.ID()},
		Voters: []nex.TwoPhaseVoter{
			{Actor: alicePub.ID(), Weight: 1},
			{Actor: bobPub.ID(), Weight: 1},
		},
		GenesisOptions: []nex.AccordOption{
			{ID: "opt-a", Title: "A", Priority: 1, Binding: nex.OptionBinding{Kind: nex.BindingDisposition, Disposition: nex.DispositionContinue, ActionHash: nex.Hash("a"), ParametersHash: nex.Hash("pa")}},
			{ID: "opt-b", Title: "B", Priority: 2, Binding: nex.OptionBinding{Kind: nex.BindingDisposition, Disposition: nex.DispositionHold, ActionHash: nex.Hash("b"), ParametersHash: nex.Hash("pb")}},
		},
		MaxOptions:             2,
		BallotMode:             nex.BallotSingleChoice,
		MinParticipationCount:  1,
		MinParticipationWeight: 1,
		MinApprovalCount:       1,
		MinApprovalWeight:      1,
		TieBreak:               nex.TieBreakDeadlock,
		VoteCloseAt:            300,
		ResolveByAt:            400,
	}
	_, openAccV3, err := alice.OpenAccord(accSpec)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(openAccV3, []byte("comlink-agreement-v3\n")) {
		t.Fatalf("openAccV3 prefix = %q, want %q", openAccV3[:min(len(openAccV3), 24)], "comlink-agreement-v3\n")
	}

	// v3 CausalSoD prefix and canonical domain "comlink-causal-sod/v3".
	bundle := nex.CausalSoDProofBundle{
		Actors: []nex.ActorIdentity{
			{ID: alicePub.ID(), PubKey: alicePub.Signing, ModelFamily: "gemini", ConvID: "c-w", ForkRootConvID: "c-w"},
			{ID: revPub.ID(), PubKey: revPub.Signing, ModelFamily: "anthropic", ConvID: "c-r", ForkRootConvID: "c-r"},
			{ID: decPub.ID(), PubKey: decPub.Signing, ModelFamily: "openai", ConvID: "c-d", ForkRootConvID: "c-d", IsCoordinator: true},
		},
		Stages: []nex.StageArtifactEvent{
			{StageID: "s-1", Generation: 1, WorkerID: alicePub.ID(), Reviewers: []string{revPub.ID()}, Deciders: []string{decPub.ID()}, ArtifactLineageID: "art-1"},
		},
		Policy: nex.CausalSoDPolicy{RequireCrossFamilyAllStages: true},
	}
	rec, sodEnv, err := alice.VerifyAndStoreCausalSoD("wg-sod-1", bundle, []nex.Public{alicePub, bobPub})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(sodEnv, []byte("comlink-agreement-v3\n")) {
		t.Fatalf("sodEnv prefix = %q, want %q", sodEnv[:min(len(sodEnv), 24)], "comlink-agreement-v3\n")
	}
	rawBundle, err := json.Marshal(bundle)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.New()
	h.Write([]byte("comlink-causal-sod/v3\x00"))
	h.Write(rawBundle)
	wantDigest := hex.EncodeToString(h.Sum(nil))
	if rec.Digest != wantDigest {
		t.Fatalf("CausalSoD digest = %s, want %s (domain comlink-causal-sod/v3)", rec.Digest, wantDigest)
	}
	if _, _, err := bob.IncomingWithAck(sodEnv, alicePub); err != nil {
		t.Fatalf("bob.IncomingWithAck(sodEnv): %v", err)
	}
	lh := sha256.New()
	lh.Write([]byte("github.com/WillBeebe/comlink-causal-sod/v3\x00"))
	lh.Write(rawBundle)
	badBody, err := json.Marshal(session.Envelope{
		Version:     3,
		Kind:        "causal_sod",
		ProtocolID:  "wg-sod-bad",
		CausalSoD:   &bundle,
		Sender:      alicePub,
		CommandHash: hex.EncodeToString(lh.Sum(nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	badEnv := append([]byte("comlink-agreement-v3\n"), badBody...)
	if _, _, err := bob.IncomingWithAck(badEnv, alicePub); !errors.Is(err, adapter.ErrForeign) {
		t.Fatalf("mismatched causal-sod domain hash err = %v, want ErrForeign", err)
	}

	// Chunk prefix from SplitForWire on >60 KiB payload.
	frames, err := handset.SplitForWire(bytes.Repeat([]byte("x"), handset.SinglePacketMaxBytes+1))
	if err != nil {
		t.Fatal(err)
	}
	if len(frames) != 2 {
		t.Fatalf("len(frames) = %d, want 2", len(frames))
	}
	for i, f := range frames {
		if !bytes.HasPrefix(f, []byte("comlink-agree-chunk-v1\n")) {
			t.Fatalf("chunk %d prefix = %q, want %q", i, f[:min(len(f), 26)], "comlink-agree-chunk-v1\n")
		}
	}
}
