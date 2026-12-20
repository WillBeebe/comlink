package relayhealth

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
)

// Compile-time exact struct-shape guards: adding any unreviewed field (e.g., transcript,
// speech, payload, ciphertext, body, text, or prompt) breaks compilation immediately.
var (
	_ = struct {
		RelayID   string
		Outcome   string
		Bucket    HealthBucket
		Acked     bool
		LatencyMS uint16
	}(Telemetry{})

	_ = struct {
		Fast     int `json:"fast"`
		Normal   int `json:"normal"`
		Slow     int `json:"slow"`
		Degraded int `json:"degraded"`
	}(RTTTiers{})

	_ = struct {
		Success    int `json:"success"`
		Timeout    int `json:"timeout"`
		Drop       int `json:"drop"`
		Congestion int `json:"congestion"`
	}(OutcomeBuckets{})

	_ = struct {
		RelayID       string         `json:"relay_id"`
		Samples       int            `json:"samples"`
		Hits          int            `json:"hits"`
		Tail          uint32         `json:"tail"`
		LatencySumMS  uint64         `json:"latency_sum_ms"`
		RTTTiers      RTTTiers       `json:"rtt_tiers"`
		Buckets       OutcomeBuckets `json:"buckets"`
		ErrorDebt     int            `json:"error_debt"`
		AlarmActive   bool           `json:"alarm_active"`
		AlarmCount    int            `json:"alarm_count"`
		ProbeBudget   int            `json:"probe_budget"`
		LastTick      uint64         `json:"last_tick"`
		CooldownUntil uint64         `json:"cooldown_until"`
	}(RelayRecord{})

	_ = struct {
		Schema string        `json:"schema"`
		Window int           `json:"window"`
		Tick   uint64        `json:"tick"`
		Relays []RelayRecord `json:"relays"`
	}(Snapshot{})
)

func TestZeroTranscriptSchemaReflectionEnforcement(t *testing.T) {
	forbidden := []string{
		"transcript", "speech", "payload", "ciphertext", "plaintext",
		"body", "text", "prompt", "message", "utterance", "content",
		"secret", "reason", "sender", "call", "peer_name", "conversation",
	}

	types := []reflect.Type{
		reflect.TypeOf(Telemetry{}),
		reflect.TypeOf(RTTTiers{}),
		reflect.TypeOf(OutcomeBuckets{}),
		reflect.TypeOf(RelayRecord{}),
		reflect.TypeOf(Snapshot{}),
		reflect.TypeOf(RelayScore{}),
		reflect.TypeOf(ShiftReport{}),
		reflect.TypeOf(RenewalState{}),
		reflect.TypeOf(ProbeDecision{}),
		reflect.TypeOf(relayState{}),
	}

	var checkType func(rt reflect.Type, path string)
	checkType = func(rt reflect.Type, path string) {
		for rt.Kind() == reflect.Pointer || rt.Kind() == reflect.Slice || rt.Kind() == reflect.Array {
			if rt.Kind() == reflect.Slice && rt.Elem().Kind() == reflect.Uint8 {
				t.Fatalf("forbidden raw byte slice at %s (%s)", path, rt)
			}
			rt = rt.Elem()
		}
		if rt.Kind() == reflect.Interface || rt.Kind() == reflect.Map {
			t.Fatalf("forbidden dynamic container at %s (%s)", path, rt)
		}
		if rt.Kind() != reflect.Struct {
			return
		}
		for i := range rt.NumField() {
			f := rt.Field(i)
			nameLower := strings.ToLower(f.Name)
			jsonTag := strings.ToLower(strings.Split(f.Tag.Get("json"), ",")[0])
			for _, bad := range forbidden {
				if strings.Contains(nameLower, bad) || strings.Contains(jsonTag, bad) {
					t.Fatalf("forbidden field %q (json:%q) matches %q in %s", f.Name, jsonTag, bad, path)
				}
			}
			checkType(f.Type, path+"."+f.Name)
		}
	}

	for _, rt := range types {
		checkType(rt, rt.Name())
	}
}

func TestFariPolicyPinAndAllRefrains(t *testing.T) {
	raw, err := os.ReadFile("policy.fari")
	if err != nil {
		t.Fatalf("read policy.fari: %v", err)
	}
	got := fmt.Sprintf("%x", sha256.Sum256(raw))
	if got != SourceSHA256 {
		t.Fatalf("policy.fari SHA-256 = %s, want %s", got, SourceSHA256)
	}

	if ok, err := SwitchRelay(true, 4, 2, true); err != nil || !ok {
		t.Fatalf("SwitchRelay(true,4,2,true) = (%v,%v), want (true,nil)", ok, err)
	}
	if ok, err := SwitchRelay(true, 4, 2, false); err != nil || ok {
		t.Fatalf("SwitchRelay must reject zeroText=false, got (%v,%v)", ok, err)
	}
	if ok, err := SwitchRelay(false, 4, 2, true); err != nil || ok {
		t.Fatalf("SwitchRelay must reject unmatched windows, got (%v,%v)", ok, err)
	}
	if ok, err := SwitchRelay(true, 1, 2, true); err != nil || ok {
		t.Fatalf("SwitchRelay must reject lead < margin, got (%v,%v)", ok, err)
	}
	if _, err := SwitchRelay(true, 33, 2, true); err == nil {
		t.Fatal("SwitchRelay must reject out-of-range lead > 32")
	}

	if ok, err := ObserveAllowed(true, true, false); err != nil || ok {
		t.Fatalf("ObserveAllowed must reject zeroText=false, got (%v,%v)", ok, err)
	}
	if ok, err := ShiftDetected(true, 4, 4); err != nil || !ok {
		t.Fatalf("ShiftDetected(true,4,4) = (%v,%v), want (true,nil)", ok, err)
	}
	if ok, err := ShiftDetected(false, 6, 4); err != nil || ok {
		t.Fatalf("ShiftDetected(false,6,4) must abstain, got (%v,%v)", ok, err)
	}
	if ok, err := RenewalAlarm(17); err != nil || ok {
		t.Fatalf("RenewalAlarm(17) = (%v,%v), want (false,nil)", ok, err)
	}
	if ok, err := RenewalAlarm(18); err != nil || !ok {
		t.Fatalf("RenewalAlarm(18) = (%v,%v), want (true,nil)", ok, err)
	}
	if ok, err := RecallProbeAllowed(true, 4, true); err != nil || !ok {
		t.Fatalf("RecallProbeAllowed(true,4,true) = (%v,%v), want (true,nil)", ok, err)
	}
	if ok, err := RecallProbeAllowed(true, 4, false); err != nil || ok {
		t.Fatalf("RecallProbeAllowed must reject zeroText=false, got (%v,%v)", ok, err)
	}
	if ok, err := RecallProbeAllowed(false, 4, true); err != nil || ok {
		t.Fatalf("RecallProbeAllowed must reject active cooldown, got (%v,%v)", ok, err)
	}
}

func TestRTTTiersAndOutcomeBuckets(t *testing.T) {
	var tr Tracker // zero value defaults to Recent16Window (16)
	if tr.Window() != Recent16Window {
		t.Fatalf("zero-value Tracker Window = %d, want %d", tr.Window(), Recent16Window)
	}

	samples := []Telemetry{
		{RelayID: "relay-a", Outcome: OutcomeSwitchAccepted, Acked: true, LatencyMS: 25},                       // fast + success
		{RelayID: "relay-a", Outcome: OutcomeUnknown, Acked: false, LatencyMS: 120},                            // normal + timeout
		{RelayID: "relay-a", Outcome: OutcomeCallClosed, Acked: false, LatencyMS: 450},                         // slow + drop
		{RelayID: "relay-a", Outcome: OutcomeRefused, Acked: false, LatencyMS: 1500},                           // degraded + congestion
		{RelayID: "relay-a", Outcome: OutcomeNotSubmitted, Bucket: BucketTimeout, Acked: false, LatencyMS: 50}, // fast + explicit timeout
	}
	for _, s := range samples {
		if err := tr.ObserveMeta(s); err != nil {
			t.Fatalf("ObserveMeta(%+v): %v", s, err)
		}
	}

	sc, ok := tr.Score("relay-a")
	if !ok {
		t.Fatal("expected relay-a score")
	}
	wantRTT := RTTTiers{Fast: 2, Normal: 1, Slow: 1, Degraded: 1}
	if sc.RTTTiers != wantRTT {
		t.Fatalf("RTTTiers = %+v, want %+v", sc.RTTTiers, wantRTT)
	}
	wantBuckets := OutcomeBuckets{Success: 1, Timeout: 2, Drop: 1, Congestion: 1}
	if sc.Buckets != wantBuckets {
		t.Fatalf("Buckets = %+v, want %+v", sc.Buckets, wantBuckets)
	}
	if sc.RTTTiers.Total() != 5 || sc.Buckets.Total() != 5 || sc.Buckets.Success != sc.Hits {
		t.Fatalf("counter totals mismatch: %+v", sc)
	}
}

func TestObserveMetaValidationLeavesStateUnchanged(t *testing.T) {
	tr, err := NewTracker(8)
	if err != nil {
		t.Fatalf("NewTracker: %v", err)
	}
	if err := tr.ObserveMeta(Telemetry{RelayID: "relay-a", Outcome: OutcomeSwitchAccepted, Acked: true, LatencyMS: 20}); err != nil {
		t.Fatalf("ObserveMeta valid: %v", err)
	}

	badCases := []Telemetry{
		{RelayID: "", Outcome: OutcomeSwitchAccepted, Acked: true},
		{RelayID: "Relay With Spaces", Outcome: OutcomeSwitchAccepted, Acked: true},
		{RelayID: "../escape", Outcome: OutcomeSwitchAccepted, Acked: true},
		{RelayID: "relay-a", Outcome: "say_transcript_leak", Acked: false},
		{RelayID: "relay-a", Outcome: OutcomeRefused, Acked: true},
		{RelayID: "relay-a", Outcome: OutcomeUnknown, Acked: true},
		{RelayID: "relay-a", Outcome: OutcomeRefused, Bucket: BucketSuccess, Acked: false},
		{RelayID: "relay-a", Outcome: OutcomeSwitchAccepted, Bucket: BucketDrop, Acked: true},
		{RelayID: "relay-a", Outcome: OutcomeRefused, Bucket: HealthBucket("raw_text"), Acked: false},
	}
	for _, tc := range badCases {
		if err := tr.ObserveMeta(tc); err == nil {
			t.Fatalf("expected error for invalid telemetry %+v", tc)
		}
	}

	sc, ok := tr.Score("relay-a")
	if !ok || sc.Samples != 1 || sc.Hits != 1 || sc.Buckets.Success != 1 || sc.RTTTiers.Fast != 1 {
		t.Fatalf("invalid observations mutated tracker state: %+v (ok=%v)", sc, ok)
	}
}

func TestRecent16ShiftDetection(t *testing.T) {
	var tr Tracker

	// Fewer than 16 samples -> abstain.
	for range 12 {
		_ = tr.ObserveMeta(Telemetry{RelayID: "relay-s", Outcome: OutcomeSwitchAccepted, Acked: true, LatencyMS: 30})
	}
	rep, err := tr.DetectShift("relay-s", 4)
	if err != nil || rep.FullWindow || rep.Shifted {
		t.Fatalf("cold DetectShift = (%+v, %v), want abstain", rep, err)
	}

	// Fill to 16 healthy prior samples, then 16 healthy recent samples -> no shift.
	for range 20 {
		_ = tr.ObserveMeta(Telemetry{RelayID: "relay-s", Outcome: OutcomeSwitchAccepted, Acked: true, LatencyMS: 30})
	}
	rep, err = tr.DetectShift("relay-s", 4)
	if err != nil || !rep.FullWindow || rep.Shifted || rep.Drop != 0 {
		t.Fatalf("stable DetectShift = (%+v, %v), want no shift", rep, err)
	}

	// Introduce 10 failures followed by 6 successes in the recent-16 window (16 -> 6, drop = 10 >= 4).
	for i := range 16 {
		hit := i >= 10
		_ = tr.ObserveMeta(Telemetry{RelayID: "relay-s", Outcome: outcomeFor(hit), Acked: hit, LatencyMS: 250})
	}
	rep, err = tr.DetectShift("relay-s", 4)
	if err != nil || !rep.FullWindow || !rep.Shifted || rep.Recent16Hits != 6 || rep.BaselineHits != 16 || rep.Drop != 10 {
		t.Fatalf("shifted DetectShift = (%+v, %v), want Shifted=true drop=10", rep, err)
	}
}

func TestRenewalAlarmAndBoundedRecallProbing(t *testing.T) {
	tr, err := NewTracker(16)
	if err != nil {
		t.Fatalf("NewTracker: %v", err)
	}

	// Seed former partner relay-old with healthy history.
	for range 4 {
		_ = tr.ObserveMeta(Telemetry{RelayID: "relay-old", Outcome: OutcomeSwitchAccepted, Acked: true, LatencyMS: 30})
	}

	// Trigger renewal alarm on relay-bad with 6 consecutive failures (6 * +3 = 18 >= 18).
	for i := range 6 {
		_ = tr.ObserveMeta(Telemetry{RelayID: "relay-bad", Outcome: OutcomeRefused, Acked: false, LatencyMS: 900})
		st, ok := tr.RenewalStatus("relay-bad")
		if !ok {
			t.Fatal("missing renewal status")
		}
		if i < 5 && st.AlarmActive {
			t.Fatalf("alarm fired early at failure %d: %+v", i+1, st)
		}
	}
	st, _ := tr.RenewalStatus("relay-bad")
	if !st.AlarmActive || st.AlarmCount != 1 || st.ProbeBudget != MaxProbeBudget || st.ErrorDebt != 0 {
		t.Fatalf("unexpected alarm state after 6 failures: %+v", st)
	}

	// SelectRecallProbe prioritizes alarm-active non-incumbent relay-bad.
	dec, err := tr.SelectRecallProbe([]string{"relay-inc", "relay-bad", "relay-old"}, "relay-inc", 8)
	if err != nil || !dec.ShouldProbe || dec.RelayID != "relay-bad" || dec.Trigger != ProbeTriggerAlarm || dec.RemainingBudget != MaxProbeBudget {
		t.Fatalf("alarm SelectRecallProbe = (%+v, %v)", dec, err)
	}

	// Exhaust all 12 alarm probes; probe failures must not re-inflate error debt.
	for range MaxProbeBudget {
		if err := tr.RecordRecallProbe(Telemetry{RelayID: "relay-bad", Outcome: OutcomeUnknown, Acked: false, LatencyMS: 400}, 8); err != nil {
			t.Fatalf("RecordRecallProbe alarm: %v", err)
		}
	}
	st, _ = tr.RenewalStatus("relay-bad")
	if st.AlarmActive || st.ProbeBudget != 0 || st.ErrorDebt != 0 || st.CooldownUntil <= tr.Tick() {
		t.Fatalf("post-exhaustion alarm state = %+v (tick=%d)", st, tr.Tick())
	}
	// Additional probe during cooldown fails closed without mutating counters.
	if err := tr.RecordRecallProbe(Telemetry{RelayID: "relay-bad", Outcome: OutcomeSwitchAccepted, Acked: true, LatencyMS: 20}, 8); err == nil {
		t.Fatal("expected recall probe rejection during cooldown")
	}

	// Meanwhile relay-old has gone stale (> 8 ticks since its last observation) and has prior hits.
	dec, err = tr.SelectRecallProbe([]string{"relay-inc", "relay-bad", "relay-old"}, "relay-inc", 8)
	if err != nil || !dec.ShouldProbe || dec.RelayID != "relay-old" || dec.Trigger != ProbeTriggerStale || dec.RemainingBudget != DefaultRecallBudget {
		t.Fatalf("stale SelectRecallProbe = (%+v, %v)", dec, err)
	}

	// Execute exactly DefaultRecallBudget (4) bounded recall probes on relay-old, then verify 5th is blocked by cooldown.
	for range DefaultRecallBudget {
		if err := tr.RecordRecallProbe(Telemetry{RelayID: "relay-old", Outcome: OutcomeSwitchAccepted, Acked: true, LatencyMS: 25}, 8); err != nil {
			t.Fatalf("RecordRecallProbe stale: %v", err)
		}
	}
	if err := tr.RecordRecallProbe(Telemetry{RelayID: "relay-old", Outcome: OutcomeSwitchAccepted, Acked: true, LatencyMS: 25}, 8); err == nil {
		t.Fatal("expected 5th stale recall probe to fail closed once bounded budget is spent")
	}
}

func TestSelectAbstainAndSwitchHysteresis(t *testing.T) {
	tr, err := NewTracker(8)
	if err != nil {
		t.Fatalf("NewTracker: %v", err)
	}

	pick, err := tr.Select([]string{"relay-a", "relay-b"}, "", 0)
	if err != nil || pick != "" {
		t.Fatalf("cold Select = (%q, %v), want (\"\", nil)", pick, err)
	}

	if _, err := tr.Select([]string{"relay-a", "relay-b"}, "relay-a", 2); err == nil {
		t.Fatal("expected error when incumbent lacks full local window")
	}

	for i := range 8 {
		_ = tr.ObserveMeta(Telemetry{RelayID: "relay-a", Outcome: outcomeFor(i >= 3), Acked: i >= 3, LatencyMS: 30})
		_ = tr.ObserveMeta(Telemetry{RelayID: "relay-b", Outcome: outcomeFor(i >= 2), Acked: i >= 2, LatencyMS: 25})
	}
	pick, err = tr.Select([]string{"relay-a", "relay-b"}, "relay-a", 2)
	if err != nil || pick != "relay-a" {
		t.Fatalf("lead=1 margin=2 Select = (%q, %v), want relay-a", pick, err)
	}

	if err := tr.ObserveMeta(Telemetry{RelayID: "relay-b", Outcome: OutcomeSwitchAccepted, Acked: true, LatencyMS: 20}); err != nil {
		t.Fatalf("ObserveMeta relay-b: %v", err)
	}
	pick, err = tr.Select([]string{"relay-a", "relay-b"}, "relay-a", 2)
	if err != nil || pick != "relay-b" {
		t.Fatalf("lead>=2 margin=2 Select = (%q, %v), want relay-b", pick, err)
	}
}

func outcomeFor(hit bool) string {
	if hit {
		return OutcomeSwitchAccepted
	}
	return OutcomeRefused
}

func TestSnapshotTamperAndInterruptionRecovery(t *testing.T) {
	tr, err := NewTracker(8)
	if err != nil {
		t.Fatalf("NewTracker: %v", err)
	}
	for i := range 8 {
		_ = tr.ObserveMeta(Telemetry{RelayID: "relay-west", Outcome: outcomeFor(i >= 1), Acked: i >= 1, LatencyMS: 18})
		_ = tr.ObserveMeta(Telemetry{RelayID: "relay-east", Outcome: outcomeFor(i >= 4), Acked: i >= 4, LatencyMS: 450})
	}
	raw, pin, err := tr.ExportSnapshot()
	if err != nil {
		t.Fatalf("ExportSnapshot: %v", err)
	}

	dir := t.TempDir()
	boom := errors.New("simulated crash")

	// 1. Interruption BEFORE visibility point (rename): snapshot must not be visible,
	// temp file is cleaned up, and retry leaves one consistent snapshot.
	err = writePinnedSnapshotWithHooks(dir, raw, pin, func() error { return boom }, nil)
	if !errors.Is(err, boom) {
		t.Fatalf("beforeRename hook err = %v, want %v", err, boom)
	}
	if _, loadErr := LoadPinnedSnapshot(os.DirFS(dir), pin); loadErr == nil {
		t.Fatal("snapshot must not be visible after crash before rename")
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 0 {
		t.Fatalf("expected temp file cleanup on pre-rename failure, found %d entries", len(entries))
	}

	if err := WritePinnedSnapshot(dir, raw, pin); err != nil {
		t.Fatalf("recovery WritePinnedSnapshot: %v", err)
	}
	loaded, err := LoadPinnedSnapshot(os.DirFS(dir), pin)
	if err != nil {
		t.Fatalf("LoadPinnedSnapshot after recovery: %v", err)
	}
	pick, err := loaded.Select([]string{"relay-east", "relay-west"}, "relay-east", 2)
	if err != nil || pick != "relay-west" {
		t.Fatalf("recovered tracker Select = (%q, %v), want relay-west", pick, err)
	}
	sc, ok := loaded.Score("relay-east")
	if !ok || sc.RTTTiers.Slow != 8 || sc.Buckets.Success != 4 || sc.Buckets.Congestion != 4 {
		t.Fatalf("recovered RTT tiers / buckets mismatch: %+v", sc)
	}

	// 2. Interruption AFTER visibility point (rename): retry is idempotent.
	err = writePinnedSnapshotWithHooks(dir, raw, pin, nil, func() error { return boom })
	if !errors.Is(err, boom) {
		t.Fatalf("afterRename hook err = %v, want %v", err, boom)
	}
	if err := WritePinnedSnapshot(dir, raw, pin); err != nil {
		t.Fatalf("idempotent retry after post-rename crash: %v", err)
	}
	loaded2, err := LoadPinnedSnapshot(os.DirFS(dir), pin)
	if err != nil {
		t.Fatalf("LoadPinnedSnapshot after post-rename retry: %v", err)
	}
	raw2, pin2, err := loaded2.ExportSnapshot()
	if err != nil || pin2 != pin || string(raw2) != string(raw) {
		t.Fatalf("post-rename retry diverged: pin=%s want=%s", pin2, pin)
	}

	// 3. Tampered digest fails closed.
	tampered := strings.Replace(string(raw), `"hits":7`, `"hits":8`, 1)
	if err := os.WriteFile(filepath.Join(dir, pin+".json"), []byte(tampered), 0o600); err != nil {
		t.Fatalf("write tampered: %v", err)
	}
	if _, err := LoadPinnedSnapshot(os.DirFS(dir), pin); err == nil {
		t.Fatal("expected tamper error on digest mismatch")
	}

	// 4. Forged pin with inconsistent bucket totals fails closed in parseSnapshot.
	var snap Snapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	snap.Relays[0].Buckets.Timeout++ // breaks Buckets.Total() == Samples
	badRaw, _ := json.Marshal(snap)
	badPin := sha256Hex(badRaw)
	if _, err := parseSnapshot(badRaw, badPin); err == nil {
		t.Fatal("expected parseSnapshot to reject inconsistent bucket totals")
	}
}

func TestTrackerConcurrentRace(t *testing.T) {
	tr, _ := NewTracker(16)
	var wg sync.WaitGroup
	for g := range 4 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			relay := fmt.Sprintf("relay-%d", id)
			for i := range 32 {
				_ = tr.ObserveMeta(Telemetry{
					RelayID:   relay,
					Outcome:   outcomeFor(i%2 == 0),
					Acked:     i%2 == 0,
					LatencyMS: uint16(10 + id*100),
				})
				_, _ = tr.Select([]string{"relay-0", "relay-1", "relay-2", "relay-3"}, "", 0)
				_, _ = tr.DetectShift(relay, 4)
				_, _ = tr.SelectRecallProbe([]string{"relay-0", "relay-1", "relay-2", "relay-3"}, "relay-0", 8)
			}
		}(g)
	}
	wg.Wait()
	if _, pin, err := tr.ExportSnapshot(); err != nil || !pinRe.MatchString(pin) {
		t.Fatalf("ExportSnapshot after concurrent updates failed: pin=%q err=%v", pin, err)
	}
}
