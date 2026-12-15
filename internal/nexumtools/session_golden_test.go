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

	"github.com/WillBeebe/comlink/internal/handset"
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
	ProtocolV1ID      string            `json:"protocol_v1_id"`
	ProtocolV1Head    string            `json:"protocol_v1_head"`
	ProtocolV2ID      string            `json:"protocol_v2_id"`
	ProtocolV2Head    string            `json:"protocol_v2_head"`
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
	ExpectedPendingV2 string            `json:"expected_pending_v2"`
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

	// 1. Protocol v1: open -> admit -> ack (fully converged in Alice's store).
	v1OpenResp, v1Open, err := alice.OpenAgreement(bobPub, "golden v1 purpose", "golden v1 outcome", "golden/v1", "golden-v1-nonce")
	if err != nil {
		t.Fatal(err)
	}
	v1OpenAck := mustAck("v1-open", bob, v1Open, alicePub)
	mustFeedAck("v1-open-ack", alice, v1OpenAck, bobPub)

	_, v1Admit, send, err := alice.Apply(session.ApplyInput{
		ProtocolID:  v1OpenResp.AgreementID,
		Request:     "v1-alice-admit",
		Action:      "admit",
		Destination: goldenTenantBob,
	})
	if err != nil || !send {
		t.Fatalf("v1 admit: send=%v err=%v", send, err)
	}
	v1AdmitAck := mustAck("v1-admit", bob, v1Admit, alicePub)
	mustFeedAck("v1-admit-ack", alice, v1AdmitAck, bobPub)
	v1View, _, err := alice.View(v1OpenResp.AgreementID)
	if err != nil {
		t.Fatal(err)
	}
	envs["proto_v1_open.env"] = v1Open
	envs["proto_v1_open_ack.env"] = v1OpenAck
	envs["proto_v1_apply_admit.env"] = v1Admit
	envs["proto_v1_apply_admit_ack.env"] = v1AdmitAck

	// 2. Protocol v2: open (acked) -> admit (left pending in Alice's store; ack saved for replay check).
	height = 1
	v2OpenResp, v2Open, err := alice.OpenAgreementV2(bobPub, "golden v2 purpose", "golden v2 outcome", "golden/v2", "golden-v2-nonce")
	if err != nil {
		t.Fatal(err)
	}
	v2OpenAck := mustAck("v2-open", bob, v2Open, alicePub)
	mustFeedAck("v2-open-ack", alice, v2OpenAck, bobPub)

	height = 2
	_, v2Admit, send, err := alice.Apply(session.ApplyInput{
		ProtocolID:  v2OpenResp.AgreementID,
		Request:     "v2-alice-admit",
		Action:      "admit",
		Destination: goldenTenantBob,
	})
	if err != nil || !send {
		t.Fatalf("v2 admit: send=%v err=%v", send, err)
	}
	v2AdmitAck := mustAck("v2-admit", bob, v2Admit, alicePub)
	// Intentionally omit feeding v2AdmitAck to alice so PendingPeerEnvelopes has 1 pending item on disk.
	v2View, _, err := alice.View(v2OpenResp.AgreementID)
	if err != nil {
		t.Fatal(err)
	}
	envs["proto_v2_open.env"] = v2Open
	envs["proto_v2_open_ack.env"] = v2OpenAck
	envs["proto_v2_apply_admit.env"] = v2Admit
	envs["proto_v2_apply_admit_ack.env"] = v2AdmitAck

	// 3. Wire v2 Accord (comlink-agreement-v2\n): open -> public vote -> ack.
	accSpec := nex.AccordSpec{
		Version:      nex.AccordVersion,
		Nonce:        "golden-accord-v2-nonce",
		Purpose:      "golden accord v2 decision",
		Scope:        "golden/accord",
		PolicyHash:   nex.Hash("golden-accord-policy"),
		Participants: []nex.Public{alicePub, bobPub},
		Roles: []nex.AccordRoleGrant{
			{ID: "r-alice", Actor: alicePub.ID(), Scope: "golden/accord", Permissions: []nex.AccordPermission{nex.AccordPermitVote, nex.AccordPermitResolve}, Weight: 1, ExpiresAtHeight: 40, LimitsHash: nex.Hash("golden-limit")},
			{ID: "r-bob", Actor: bobPub.ID(), Scope: "golden/accord", Permissions: []nex.AccordPermission{nex.AccordPermitVote}, Weight: 1, ExpiresAtHeight: 40, LimitsHash: nex.Hash("golden-limit")},
		},
		Options: []nex.AccordOption{
			{ID: "opt-a", Title: "Option A", Priority: 1, Binding: nex.OptionBinding{Kind: nex.BindingDisposition, Disposition: "continue", ActionHash: nex.Hash("act-a"), ParametersHash: nex.Hash("par-a")}},
			{ID: "opt-b", Title: "Option B", Priority: 2, Binding: nex.OptionBinding{Kind: nex.BindingDisposition, Disposition: "hold", ActionHash: nex.Hash("act-b"), ParametersHash: nex.Hash("par-b")}},
		},
		VoteByHeight:    30,
		ResolveByHeight: 40,
		Rules: nex.DecisionRules{
			BallotMode:             nex.BallotSingleChoice,
			BallotPrivacy:          nex.BallotPrivacyPublic,
			MinParticipationCount:  1,
			MinParticipationWeight: 1,
			MinApprovalCount:       1,
			MinApprovalWeight:      1,
			Veto:                   nex.VetoPolicy{Mode: nex.VetoDisabled},
			TieBreak:               nex.TieBreakDeadlock,
		},
		MaxEvents: 32,
	}
	accView0, accOpen, err := alice.OpenAccord(accSpec)
	if err != nil {
		t.Fatal(err)
	}
	accOpenAck := mustAck("accord-open", bob, accOpen, alicePub)
	mustFeedAck("accord-open-ack", alice, accOpenAck, bobPub)

	voteCmd := nex.AccordCommand{
		RequestID: "acc-alice-vote-1",
		AccordID:  accView0.ID,
		Head:      accView0.Head,
		Actor:     alicePub.ID(),
		GrantID:   "r-alice",
		Scope:     "golden/accord",
		Action:    "vote",
		Height:    5,
		Vote: &nex.VotePayload{
			OptionID:      "opt-a",
			Position:      nex.BallotApprove,
			RationaleHash: nex.Hash("golden-vote-rationale"),
		},
	}
	accView1, accVote, err := alice.ApplyAccord(accView0.ID, voteCmd, nil, 5)
	if err != nil {
		t.Fatal(err)
	}
	accVoteAck := mustAck("accord-vote", bob, accVote, alicePub)
	mustFeedAck("accord-vote-ack", alice, accVoteAck, bobPub)
	envs["accord_v2_open.env"] = accOpen
	envs["accord_v2_open_ack.env"] = accOpenAck
	envs["accord_v2_apply_vote.env"] = accVote
	envs["accord_v2_apply_vote_ack.env"] = accVoteAck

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
		ProtocolV1ID:      v1OpenResp.AgreementID,
		ProtocolV1Head:    v1View.Head,
		ProtocolV2ID:      v2OpenResp.AgreementID,
		ProtocolV2Head:    v2View.Head,
		AccordID:          accView0.ID,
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
		ExpectedPendingV2: "proto_v2_apply_admit.env",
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

	// 3. Verify wire prefixes & replay every committed golden envelope into a fresh peer session (bob).
	prefixChecks := map[string]string{
		"proto_v1_open.env":        "comlink-agreement-v1\n",
		"proto_v1_open_ack.env":    "comlink-agreement-v1\n",
		"proto_v1_apply_admit.env": "comlink-agreement-v1\n",
		"proto_v2_open.env":        "comlink-agreement-v1\n",
		"proto_v2_apply_admit.env": "comlink-agreement-v1\n",
		"accord_v2_open.env":       "comlink-agreement-v2\n",
		"accord_v2_apply_vote.env": "comlink-agreement-v2\n",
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
	replay("proto_v1_open.env", "proto_v1_open_ack.env")
	replay("proto_v1_apply_admit.env", "proto_v1_apply_admit_ack.env")
	replay("proto_v2_open.env", "proto_v2_open_ack.env")
	replayHeight = 2
	replay("proto_v2_apply_admit.env", "proto_v2_apply_admit_ack.env")
	replay("accord_v2_open.env", "accord_v2_open_ack.env")
	replay("accord_v2_apply_vote.env", "accord_v2_apply_vote_ack.env")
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

	v1View, _, err := alice.View(want.ProtocolV1ID)
	if err != nil || v1View.Head != want.ProtocolV1Head || v1View.Phase != "admission" || len(v1View.Admitted) != 1 {
		t.Fatalf("reopened v1 view = %+v err=%v", v1View, err)
	}
	v1Conv, err := alice.PeerConvergence(want.ProtocolV1ID)
	if err != nil || !v1Conv[bobPub.ID()].Converged {
		t.Fatalf("reopened v1 convergence = %+v err=%v", v1Conv, err)
	}

	v2View, _, err := alice.View(want.ProtocolV2ID)
	if err != nil || v2View.Head != want.ProtocolV2Head {
		t.Fatalf("reopened v2 view = %+v err=%v", v2View, err)
	}
	v2Bundle, err := alice.ExportBundle(want.ProtocolV2ID)
	if err != nil || v2Bundle.Spec.Version != nex.ProtocolVersionV2 {
		t.Fatalf("reopened v2 bundle version = %d err=%v", v2Bundle.Spec.Version, err)
	}
	v2Conv, err := alice.PeerConvergence(want.ProtocolV2ID)
	if err != nil || v2Conv[bobPub.ID()].Converged || v2Conv[bobPub.ID()].PendingSteps != 1 {
		t.Fatalf("reopened v2 convergence = %+v err=%v", v2Conv, err)
	}
	pending, err := alice.PendingPeerEnvelopes(bobPub.ID(), "")
	if err != nil || len(pending) != 1 || !bytes.Equal(pending[0], committed[want.ExpectedPendingV2]) {
		t.Fatalf("PendingPeerEnvelopes len=%d err=%v", len(pending), err)
	}
	if _, isAck, err := alice.IncomingWithAck(committed["proto_v2_apply_admit_ack.env"], bobPub); err != nil || !isAck {
		t.Fatalf("applying golden v2 ack: isAck=%v err=%v", isAck, err)
	}
	v2ConvAfter, err := alice.PeerConvergence(want.ProtocolV2ID)
	if err != nil || !v2ConvAfter[bobPub.ID()].Converged {
		t.Fatalf("v2 convergence after golden ack = %+v err=%v", v2ConvAfter, err)
	}

	outbox, err := adapter.OpenOutbox(aliceProfile+".outbox", goldenStorageKey("alice"))
	if err != nil {
		t.Fatalf("OpenOutbox: %v", err)
	}
	rec, err := outbox.Get(goldenTenantAlice, "v1-alice-admit")
	if err != nil || rec.Status != adapter.StatusResolved {
		t.Fatalf("outbox v1-alice-admit = %+v err=%v", rec, err)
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
	for _, prefix := range []string{"comlink-agreement-v1\n", "comlink-agreement-v2\n", "comlink-agreement-v3\n"} {
		if !session.IsEnvelope([]byte(prefix + "{}")) {
			t.Errorf("session.IsEnvelope(%q) = false, want true", prefix)
		}
	}
	if session.IsEnvelope([]byte("github.com/WillBeebe/comlink-agreement-v1\n{}")) {
		t.Error("session.IsEnvelope unexpectedly accepted legacy-prefixed input")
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

	// v1 open + comlink-agreement-ack/v1 ack signature domain check.
	_, openV1, err := alice.OpenAgreement(bobPub, "pin wire", "pinned", "wire/golden", "wg-nonce-1")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(openV1, []byte("comlink-agreement-v1\n")) {
		t.Fatalf("openV1 prefix = %q, want %q", openV1[:min(len(openV1), 24)], "comlink-agreement-v1\n")
	}
	ackV1, _, err := bob.IncomingWithAck(openV1, alicePub)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(ackV1, []byte("comlink-agreement-v1\n")) {
		t.Fatalf("ackV1 prefix = %q, want %q", ackV1[:min(len(ackV1), 24)], "comlink-agreement-v1\n")
	}
	var decodedAck session.Envelope
	if err := json.Unmarshal(ackV1[len("comlink-agreement-v1\n"):], &decodedAck); err != nil || decodedAck.Ack == nil {
		t.Fatalf("unmarshal(ackV1) err=%v ack=%v", err, decodedAck.Ack)
	}
	if err := nex.Verify(bobPub, "comlink-agreement-ack/v1", *decodedAck.Ack, decodedAck.AckSignature); err != nil {
		t.Fatalf("ack signature failed canonical domain comlink-agreement-ack/v1: %v", err)
	}
	if err := nex.Verify(bobPub, "github.com/WillBeebe/comlink-agreement-ack/v1", *decodedAck.Ack, decodedAck.AckSignature); err == nil {
		t.Fatal("ack signature unexpectedly verified under legacy domain")
	}

	// v2 accord envelope prefix.
	accSpec := nex.AccordSpec{
		Version:      nex.AccordVersion,
		Nonce:        "wg-acc-1",
		Purpose:      "pin v2 wire",
		Scope:        "wire/golden",
		PolicyHash:   nex.Hash("policy"),
		Participants: []nex.Public{alicePub, bobPub},
		Roles: []nex.AccordRoleGrant{
			{ID: "r-a", Actor: alicePub.ID(), Scope: "wire/golden", Permissions: []nex.AccordPermission{nex.AccordPermitVote, nex.AccordPermitResolve}, Weight: 1, ExpiresAtHeight: 40, LimitsHash: nex.Hash("l")},
			{ID: "r-b", Actor: bobPub.ID(), Scope: "wire/golden", Permissions: []nex.AccordPermission{nex.AccordPermitVote}, Weight: 1, ExpiresAtHeight: 40, LimitsHash: nex.Hash("l")},
		},
		Options: []nex.AccordOption{
			{ID: "opt-a", Title: "A", Priority: 1, Binding: nex.OptionBinding{Kind: nex.BindingDisposition, Disposition: "continue", ActionHash: nex.Hash("a"), ParametersHash: nex.Hash("pa")}},
			{ID: "opt-b", Title: "B", Priority: 2, Binding: nex.OptionBinding{Kind: nex.BindingDisposition, Disposition: "hold", ActionHash: nex.Hash("b"), ParametersHash: nex.Hash("pb")}},
		},
		VoteByHeight:    30,
		ResolveByHeight: 40,
		Rules: nex.DecisionRules{
			BallotMode:             nex.BallotSingleChoice,
			BallotPrivacy:          nex.BallotPrivacyPublic,
			MinParticipationCount:  1,
			MinParticipationWeight: 1,
			MinApprovalCount:       1,
			MinApprovalWeight:      1,
			Veto:                   nex.VetoPolicy{Mode: nex.VetoDisabled},
			TieBreak:               nex.TieBreakDeadlock,
		},
		MaxEvents: 16,
	}
	_, openV2, err := alice.OpenAccord(accSpec)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(openV2, []byte("comlink-agreement-v2\n")) {
		t.Fatalf("openV2 prefix = %q, want %q", openV2[:min(len(openV2), 24)], "comlink-agreement-v2\n")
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
