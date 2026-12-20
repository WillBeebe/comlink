// Package relayhealth provides strictly metadata-only advisory relay health
// tracking and content-addressed SHA-256 snapshot verification for Comlink.
//
// It preserves Comlink's zero-transcript and authority boundaries:
//   - Never inspects or stores speech, prompts, call bodies, or peer names.
//   - Never grants admission, answers calls, or mutates DeliveryEnvelope state.
//   - Fails closed to abstention on cold, invalid, stale, or tampered state.
package relayhealth

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/bits"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
)

const (
	// MaxRelays bounds tracked relay cardinality to keep snapshots small and deterministic.
	MaxRelays = 128
	// Recent16Window is the rolling window used for recent-16 shift detection and default scoring.
	Recent16Window = 16
	// DefaultWindow defaults zero-value Trackers to the recent-16 shift window.
	DefaultWindow = Recent16Window
	// MaxWindow is the maximum sliding window matching Fari 4 type Window = Range<0,32>.
	MaxWindow = 32
	// MaxErrorDebt matches Fari 4 type Debt = Range<0,20>.
	MaxErrorDebt = 20
	// MaxProbeBudget matches Fari 4 type ProbeBudget = Range<0,12>.
	MaxProbeBudget = 12
	// DefaultRecallBudget bounds probes granted to a stale former-partner relay per recall cycle.
	DefaultRecallBudget = 4
	// DefaultRecallCooldown enforces minimum logical ticks between completed recall probe cycles.
	DefaultRecallCooldown uint64 = 16
	// SnapshotSchema identifies the canonical SHA-256 relay-health snapshot format.
	SnapshotSchema = "comlink-relayhealth-v1"

	// RTT tier upper bounds (milliseconds).
	RTTFastMaxMS   uint16 = 50
	RTTNormalMaxMS uint16 = 200
	RTTSlowMaxMS   uint16 = 1000

	maxSamples       = 1_000_000_000
	maxSnapshotBytes = 64 * 1024

	// Delivery outcome enum values mirroring comlink/delivery and adapter/outcomepolicy.
	OutcomeNotSubmitted   = "not_submitted"
	OutcomeRefused        = "refused"
	OutcomeSwitchAccepted = "switch_accepted"
	OutcomeUnknown        = "unknown"
	OutcomeCallClosed     = "call_closed"

	// Closed trigger labels for bounded recall probe decisions.
	ProbeTriggerAlarm = "renewal_alarm"
	ProbeTriggerStale = "stale_recall"
)

// HealthBucket classifies a delivery attempt into strictly bounded metadata counters.
type HealthBucket string

const (
	BucketSuccess    HealthBucket = "success"
	BucketTimeout    HealthBucket = "timeout"
	BucketDrop       HealthBucket = "drop"
	BucketCongestion HealthBucket = "congestion"
)

// RTTTier classifies bounded millisecond latency into four discrete tiers.
type RTTTier string

const (
	RTTFast     RTTTier = "fast"
	RTTNormal   RTTTier = "normal"
	RTTSlow     RTTTier = "slow"
	RTTDegraded RTTTier = "degraded"
)

var (
	relayIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)
	pinRe     = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// ValidRelayID reports whether id is a bounded identifier free of whitespace or prose.
func ValidRelayID(id string) bool {
	return relayIDRe.MatchString(id)
}

// ValidOutcome reports whether outcome is one of Comlink's closed delivery enums.
func ValidOutcome(outcome string) bool {
	switch outcome {
	case OutcomeNotSubmitted, OutcomeRefused, OutcomeSwitchAccepted, OutcomeUnknown, OutcomeCallClosed:
		return true
	default:
		return false
	}
}

// ValidBucket reports whether b is one of the four closed metadata health buckets.
func ValidBucket(b HealthBucket) bool {
	switch b {
	case BucketSuccess, BucketTimeout, BucketDrop, BucketCongestion:
		return true
	default:
		return false
	}
}

// ClassifyRTT maps millisecond latency into one of four bounded RTT tiers.
func ClassifyRTT(latencyMS uint16) RTTTier {
	switch {
	case latencyMS <= RTTFastMaxMS:
		return RTTFast
	case latencyMS <= RTTNormalMaxMS:
		return RTTNormal
	case latencyMS <= RTTSlowMaxMS:
		return RTTSlow
	default:
		return RTTDegraded
	}
}

// ClassifyBucket maps a closed Comlink delivery outcome and ack flag to its default bucket.
func ClassifyBucket(outcome string, acked bool) (HealthBucket, error) {
	switch outcome {
	case OutcomeSwitchAccepted:
		if acked {
			return BucketSuccess, nil
		}
		return BucketDrop, nil
	case OutcomeUnknown:
		return BucketTimeout, nil
	case OutcomeRefused:
		return BucketCongestion, nil
	case OutcomeNotSubmitted, OutcomeCallClosed:
		return BucketDrop, nil
	default:
		return "", errors.New("relayhealth: invalid delivery outcome")
	}
}

func resolveBucket(s Telemetry) (HealthBucket, error) {
	if s.Acked && s.Outcome != OutcomeSwitchAccepted {
		return "", errors.New("relayhealth: acked requires switch_accepted outcome")
	}
	if s.Bucket == "" {
		return ClassifyBucket(s.Outcome, s.Acked)
	}
	if !ValidBucket(s.Bucket) {
		return "", errors.New("relayhealth: invalid health bucket")
	}
	hit := s.Outcome == OutcomeSwitchAccepted && s.Acked
	if hit && s.Bucket != BucketSuccess {
		return "", errors.New("relayhealth: accepted acked sample requires success bucket")
	}
	if !hit && s.Bucket == BucketSuccess {
		return "", errors.New("relayhealth: non-accepted sample cannot use success bucket")
	}
	return s.Bucket, nil
}

// RTTTiers holds exact sample counts per discrete millisecond latency tier.
type RTTTiers struct {
	Fast     int `json:"fast"`
	Normal   int `json:"normal"`
	Slow     int `json:"slow"`
	Degraded int `json:"degraded"`
}

// Total returns the sum of counts across all four RTT tiers.
func (r RTTTiers) Total() int {
	return r.Fast + r.Normal + r.Slow + r.Degraded
}

func (r *RTTTiers) add(latencyMS uint16) {
	switch ClassifyRTT(latencyMS) {
	case RTTFast:
		r.Fast++
	case RTTNormal:
		r.Normal++
	case RTTSlow:
		r.Slow++
	default:
		r.Degraded++
	}
}

func (r RTTTiers) valid(samples int) bool {
	return r.Fast >= 0 && r.Normal >= 0 && r.Slow >= 0 && r.Degraded >= 0 && r.Total() == samples
}

// OutcomeBuckets holds exact sample counts across success, timeout, drop, and congestion.
type OutcomeBuckets struct {
	Success    int `json:"success"`
	Timeout    int `json:"timeout"`
	Drop       int `json:"drop"`
	Congestion int `json:"congestion"`
}

// Total returns the sum of counts across all four outcome buckets.
func (b OutcomeBuckets) Total() int {
	return b.Success + b.Timeout + b.Drop + b.Congestion
}

func (b *OutcomeBuckets) add(bucket HealthBucket) {
	switch bucket {
	case BucketSuccess:
		b.Success++
	case BucketTimeout:
		b.Timeout++
	case BucketDrop:
		b.Drop++
	case BucketCongestion:
		b.Congestion++
	}
}

func (b OutcomeBuckets) valid(samples, hits int) bool {
	return b.Success >= 0 && b.Timeout >= 0 && b.Drop >= 0 && b.Congestion >= 0 &&
		b.Total() == samples && b.Success == hits
}

// Telemetry holds strictly bounded metadata for one relay delivery attempt.
// Speech text, ciphertext, call payloads, and peer names are excluded by type.
type Telemetry struct {
	RelayID   string
	Outcome   string
	Bucket    HealthBucket
	Acked     bool
	LatencyMS uint16
}

// RelayScore reports the advisory windowed health summary for a single relay.
type RelayScore struct {
	RelayID      string         `json:"relay_id"`
	Rate         float64        `json:"rate"`
	Recent16Rate float64        `json:"recent16_rate"`
	Recent16Hits int            `json:"recent16_hits"`
	Samples      int            `json:"samples"`
	Hits         int            `json:"hits"`
	AvgLatency   uint16         `json:"avg_latency_ms"`
	RTTTiers     RTTTiers       `json:"rtt_tiers"`
	Buckets      OutcomeBuckets `json:"buckets"`
	ErrorDebt    int            `json:"error_debt"`
	AlarmActive  bool           `json:"alarm_active"`
	ProbeBudget  int            `json:"probe_budget"`
}

// ShiftReport reports recent-16 rolling shift detection for a relay.
type ShiftReport struct {
	RelayID      string `json:"relay_id"`
	FullWindow   bool   `json:"full_window"`
	Recent16Hits int    `json:"recent16_hits"`
	BaselineHits int    `json:"baseline_hits"`
	Drop         int    `json:"drop"`
	Shifted      bool   `json:"shifted"`
}

// RenewalState exposes the bounded error-debt renewal alarm state of one relay.
type RenewalState struct {
	RelayID       string `json:"relay_id"`
	ErrorDebt     int    `json:"error_debt"`
	AlarmActive   bool   `json:"alarm_active"`
	AlarmCount    int    `json:"alarm_count"`
	ProbeBudget   int    `json:"probe_budget"`
	CooldownUntil uint64 `json:"cooldown_until"`
}

// ProbeDecision reports an advisory bounded recall probe selection.
type ProbeDecision struct {
	RelayID         string `json:"relay_id"`
	Trigger         string `json:"trigger"`
	RemainingBudget int    `json:"remaining_budget"`
	ShouldProbe     bool   `json:"should_probe"`
}

// RelayRecord is the canonical persisted counter entry for one relay.
type RelayRecord struct {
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
}

// Snapshot is an immutable, content-addressed summary of bounded relay counts.
type Snapshot struct {
	Schema string        `json:"schema"`
	Window int           `json:"window"`
	Tick   uint64        `json:"tick"`
	Relays []RelayRecord `json:"relays"`
}

type relayState struct {
	samples       int
	hits          int
	tail          uint32
	latencySumMS  uint64
	rttTiers      RTTTiers
	buckets       OutcomeBuckets
	errorDebt     int
	alarmActive   bool
	alarmCount    int
	probeBudget   int
	lastTick      uint64
	cooldownUntil uint64
}

// Tracker maintains bounded per-relay metadata counters in memory.
// Its zero value is usable with a 16-sample recent window and is safe for concurrent use.
type Tracker struct {
	mu     sync.RWMutex
	window int
	tick   uint64
	relays map[string]*relayState
}

// NewTracker constructs a Tracker with an explicit sliding window in [1, MaxWindow].
func NewTracker(window int) (*Tracker, error) {
	if window < 1 || window > MaxWindow {
		return nil, fmt.Errorf("relayhealth: window %d outside [1,%d]", window, MaxWindow)
	}
	return &Tracker{window: window}, nil
}

func (t *Tracker) windowSize() int {
	if t.window >= 1 && t.window <= MaxWindow {
		return t.window
	}
	return DefaultWindow
}

// Window returns the configured sliding window width.
func (t *Tracker) Window() int {
	if t == nil {
		return 0
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.windowSize()
}

// Tick returns the tracker's monotonic logical observation counter.
func (t *Tracker) Tick() uint64 {
	if t == nil {
		return 0
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.tick
}

func validateTelemetry(s Telemetry) (HealthBucket, error) {
	validRelay := ValidRelayID(s.RelayID)
	validOutcome := ValidOutcome(s.Outcome)
	allowed, err := ObserveAllowed(validRelay, validOutcome, true)
	if err != nil || !allowed {
		return "", errors.New("relayhealth: invalid relay ID or outcome metadata")
	}
	return resolveBucket(s)
}

func applyCounters(st *relayState, bucket HealthBucket, latencyMS uint16, tick uint64) {
	hit := bucket == BucketSuccess
	st.tail <<= 1
	if hit {
		st.tail |= 1
		st.hits++
	}
	st.samples++
	st.latencySumMS += uint64(latencyMS)
	st.rttTiers.add(latencyMS)
	st.buckets.add(bucket)
	st.lastTick = tick
}

// ObserveMeta records one bounded metadata sample atomically.
// All validation completes before state becomes visible; invalid inputs leave
// Tracker completely unchanged.
func (t *Tracker) ObserveMeta(s Telemetry) error {
	if t == nil {
		return errors.New("relayhealth: nil tracker")
	}
	bucket, err := validateTelemetry(s)
	if err != nil {
		return err
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	st, exists := t.relays[s.RelayID]
	if !exists {
		if len(t.relays) >= MaxRelays {
			return errors.New("relayhealth: relay capacity exceeded")
		}
		if t.relays == nil {
			t.relays = make(map[string]*relayState)
		}
		st = &relayState{}
		t.relays[s.RelayID] = st
	}
	if st.samples >= maxSamples {
		return errors.New("relayhealth: sample limit reached")
	}

	t.tick++
	applyCounters(st, bucket, s.LatencyMS, t.tick)

	// Update error-debt renewal alarm on non-probe observations (mirroring memoria/routing).
	if bucket == BucketSuccess {
		st.errorDebt = max(0, st.errorDebt-2)
	} else {
		st.errorDebt = min(MaxErrorDebt, st.errorDebt+3)
	}
	if alarm, err := RenewalAlarm(uint64(st.errorDebt)); err == nil && alarm {
		st.errorDebt = 0
		st.alarmActive = true
		st.alarmCount++
		st.probeBudget = MaxProbeBudget
		st.cooldownUntil = 0
	}
	return nil
}

func windowMask(w int) uint32 {
	if w >= 32 {
		return ^uint32(0)
	}
	return (uint32(1) << w) - 1
}

func scoreState(id string, st *relayState, w int) RelayScore {
	if st == nil || st.samples == 0 {
		return RelayScore{RelayID: id}
	}
	ws := min(w, st.samples)
	wh := bits.OnesCount32(st.tail & windowMask(ws))
	r16s := min(Recent16Window, st.samples)
	r16h := bits.OnesCount32(st.tail & windowMask(r16s))
	avg := uint16(min(uint64(65535), st.latencySumMS/uint64(st.samples)))
	return RelayScore{
		RelayID:      id,
		Rate:         float64(wh+1) / float64(ws+2),
		Recent16Rate: float64(r16h+1) / float64(r16s+2),
		Recent16Hits: r16h,
		Samples:      ws,
		Hits:         wh,
		AvgLatency:   avg,
		RTTTiers:     st.rttTiers,
		Buckets:      st.buckets,
		ErrorDebt:    st.errorDebt,
		AlarmActive:  st.alarmActive,
		ProbeBudget:  st.probeBudget,
	}
}

// Score returns the windowed advisory score, RTT tiers, and outcome buckets for relayID.
func (t *Tracker) Score(relayID string) (RelayScore, bool) {
	if t == nil || !ValidRelayID(relayID) {
		return RelayScore{}, false
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	st, ok := t.relays[relayID]
	if !ok || st.samples == 0 {
		return RelayScore{}, false
	}
	return scoreState(relayID, st, t.windowSize()), true
}

// DetectShift evaluates the recent-16 rolling shift window against prior observations
// using the Fari 4 ShiftDetected boundary. Abstains (FullWindow=false, Shifted=false)
// until at least 16 recent samples and sufficient baseline history exist.
func (t *Tracker) DetectShift(relayID string, dropThreshold int) (ShiftReport, error) {
	if t == nil {
		return ShiftReport{}, errors.New("relayhealth: nil tracker")
	}
	if !ValidRelayID(relayID) {
		return ShiftReport{}, errors.New("relayhealth: invalid relay ID")
	}
	if dropThreshold < 1 || dropThreshold > Recent16Window {
		return ShiftReport{}, fmt.Errorf("relayhealth: shift threshold %d outside [1,%d]", dropThreshold, Recent16Window)
	}

	t.mu.RLock()
	defer t.mu.RUnlock()

	st, ok := t.relays[relayID]
	if !ok || st.samples < Recent16Window {
		return ShiftReport{RelayID: relayID}, nil
	}

	recent16 := bits.OnesCount16(uint16(st.tail))
	var baseline int
	if st.samples >= 32 {
		baseline = bits.OnesCount16(uint16(st.tail >> 16))
	} else {
		priorN := st.samples - Recent16Window
		if priorN < 4 {
			return ShiftReport{RelayID: relayID, Recent16Hits: recent16}, nil
		}
		priorHits := st.hits - recent16
		baseline = (priorHits * Recent16Window) / priorN
	}

	drop := max(0, baseline-recent16)
	shifted, err := ShiftDetected(true, uint64(drop), uint64(dropThreshold))
	if err != nil {
		return ShiftReport{}, err
	}
	return ShiftReport{
		RelayID:      relayID,
		FullWindow:   true,
		Recent16Hits: recent16,
		BaselineHits: baseline,
		Drop:         drop,
		Shifted:      shifted,
	}, nil
}

// RenewalStatus returns the current bounded error-debt renewal alarm state for relayID.
func (t *Tracker) RenewalStatus(relayID string) (RenewalState, bool) {
	if t == nil || !ValidRelayID(relayID) {
		return RenewalState{}, false
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	st, ok := t.relays[relayID]
	if !ok {
		return RenewalState{}, false
	}
	return RenewalState{
		RelayID:       relayID,
		ErrorDebt:     st.errorDebt,
		AlarmActive:   st.alarmActive,
		AlarmCount:    st.alarmCount,
		ProbeBudget:   st.probeBudget,
		CooldownUntil: st.cooldownUntil,
	}, true
}

// SelectRecallProbe returns an advisory bounded recall probe decision for a non-incumbent
// candidate that either has an active renewal alarm or is a stale former partner whose
// cooldown has elapsed. Returns ShouldProbe=false (abstain) when no candidate is eligible.
func (t *Tracker) SelectRecallProbe(candidates []string, incumbent string, staleAge uint64) (ProbeDecision, error) {
	if t == nil {
		return ProbeDecision{}, errors.New("relayhealth: nil tracker")
	}
	if len(candidates) > MaxRelays || staleAge == 0 {
		return ProbeDecision{}, errors.New("relayhealth: invalid candidates or stale age")
	}
	if incumbent != "" && !ValidRelayID(incumbent) {
		return ProbeDecision{}, errors.New("relayhealth: invalid incumbent relay")
	}

	t.mu.RLock()
	defer t.mu.RUnlock()

	seen := make(map[string]bool, len(candidates))
	var chosen ProbeDecision
	var chosenTick uint64
	chosenAlarm := false

	for _, id := range candidates {
		if !ValidRelayID(id) || seen[id] {
			return ProbeDecision{}, errors.New("relayhealth: invalid or duplicate candidate relay")
		}
		seen[id] = true
		if id == incumbent {
			continue
		}
		st := t.relays[id]
		if st == nil || st.samples == 0 {
			continue
		}

		cooldownReady := t.tick >= st.cooldownUntil
		var trigger string
		var budget int

		switch {
		case st.alarmActive && st.probeBudget > 0:
			trigger = ProbeTriggerAlarm
			budget = st.probeBudget
		case st.hits > 0 && t.tick >= st.lastTick && t.tick-st.lastTick >= staleAge && cooldownReady:
			trigger = ProbeTriggerStale
			budget = st.probeBudget
			if budget == 0 {
				budget = DefaultRecallBudget
			}
		default:
			continue
		}

		ok, err := RecallProbeAllowed(cooldownReady, uint64(budget), true)
		if err != nil || !ok {
			continue
		}

		isAlarm := trigger == ProbeTriggerAlarm
		if !chosen.ShouldProbe ||
			(isAlarm && !chosenAlarm) ||
			(isAlarm == chosenAlarm && st.lastTick < chosenTick) ||
			(isAlarm == chosenAlarm && st.lastTick == chosenTick && id < chosen.RelayID) {
			chosen = ProbeDecision{
				RelayID:         id,
				Trigger:         trigger,
				RemainingBudget: budget,
				ShouldProbe:     true,
			}
			chosenTick = st.lastTick
			chosenAlarm = isAlarm
		}
	}
	return chosen, nil
}

// RecordRecallProbe consumes one bounded probe from the relay's probe budget and
// records the probe's bounded metadata without inflating renewal error debt.
// Fails closed before mutating state if budget is exhausted or cooldown is active.
func (t *Tracker) RecordRecallProbe(s Telemetry, staleAge uint64) error {
	if t == nil {
		return errors.New("relayhealth: nil tracker")
	}
	if staleAge == 0 {
		return errors.New("relayhealth: stale age must be positive")
	}
	bucket, err := validateTelemetry(s)
	if err != nil {
		return err
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	st, ok := t.relays[s.RelayID]
	if !ok || st.samples == 0 {
		return errors.New("relayhealth: recall probe requires prior partner history")
	}
	if st.samples >= maxSamples {
		return errors.New("relayhealth: sample limit reached")
	}

	cooldownReady := t.tick >= st.cooldownUntil
	budget := st.probeBudget
	armedStale := false
	if budget == 0 && !st.alarmActive && st.hits > 0 && cooldownReady && t.tick >= st.lastTick && t.tick-st.lastTick >= staleAge {
		budget = DefaultRecallBudget
		armedStale = true
	}

	allowed, err := RecallProbeAllowed(cooldownReady, uint64(budget), true)
	if err != nil || !allowed {
		return errors.New("relayhealth: recall probe budget exhausted or cooldown active")
	}

	if armedStale {
		st.probeBudget = budget
	}
	t.tick++
	applyCounters(st, bucket, s.LatencyMS, t.tick)
	st.probeBudget--
	if st.probeBudget == 0 {
		st.alarmActive = false
		st.cooldownUntil = t.tick + DefaultRecallCooldown
	}
	return nil
}

// Select returns an advisory relay choice from candidates, or "" when abstaining.
// When incumbent is non-empty, both incumbent and challenger must have complete
// local windows and pass the Fari 4 SwitchRelay hysteresis guard before switching.
func (t *Tracker) Select(candidates []string, incumbent string, margin int) (string, error) {
	if t == nil {
		return "", errors.New("relayhealth: nil tracker")
	}
	t.mu.RLock()
	defer t.mu.RUnlock()

	w := t.windowSize()
	if len(candidates) > MaxRelays {
		return "", errors.New("relayhealth: too many candidates")
	}
	if incumbent == "" {
		if margin != 0 {
			return "", errors.New("relayhealth: margin must be zero without incumbent")
		}
	} else {
		if !ValidRelayID(incumbent) || margin < 1 || margin > w {
			return "", errors.New("relayhealth: invalid incumbent or switch margin")
		}
	}

	seen := make(map[string]bool, len(candidates))
	var incScore RelayScore
	incPresent := false
	var best RelayScore

	for _, id := range candidates {
		if !ValidRelayID(id) || seen[id] {
			return "", errors.New("relayhealth: invalid or duplicate candidate relay")
		}
		seen[id] = true
		sc := scoreState(id, t.relays[id], w)
		if id == incumbent {
			incScore = sc
			incPresent = true
		}
		if sc.Samples == 0 {
			continue
		}
		if incumbent != "" && sc.Samples < w {
			continue
		}
		if best.RelayID == "" || betterScore(sc, best) {
			best = sc
		}
	}

	if incumbent != "" {
		if !incPresent || incScore.Samples < w {
			return "", errors.New("relayhealth: incumbent requires full local window")
		}
		if best.RelayID == "" || best.RelayID == incumbent {
			return incumbent, nil
		}
		lead := uint64(0)
		if best.Hits > incScore.Hits {
			lead = uint64(best.Hits - incScore.Hits)
		}
		ok, err := SwitchRelay(best.Samples == w && incScore.Samples == w, lead, uint64(margin), true)
		if err != nil {
			return "", err
		}
		if !ok {
			return incumbent, nil
		}
		return best.RelayID, nil
	}

	return best.RelayID, nil
}

func betterScore(a, b RelayScore) bool {
	if a.Rate != b.Rate {
		return a.Rate > b.Rate
	}
	if a.AvgLatency != b.AvgLatency {
		return a.AvgLatency < b.AvgLatency
	}
	return a.RelayID < b.RelayID
}

// AdviseRelay adapts Tracker to an advisory-only selection contract using a
// conservative default switch margin when an incumbent is provided.
func (t *Tracker) AdviseRelay(candidates []string, incumbent string) (string, error) {
	if incumbent == "" {
		return t.Select(candidates, "", 0)
	}
	w := t.Window()
	margin := max(1, w/4)
	return t.Select(candidates, incumbent, margin)
}

func sha256Hex(raw []byte) string {
	return fmt.Sprintf("%x", sha256.Sum256(raw))
}

// ExportSnapshot produces canonical sorted JSON and its 64-hex SHA-256 pin.
func (t *Tracker) ExportSnapshot() ([]byte, string, error) {
	if t == nil {
		return nil, "", errors.New("relayhealth: nil tracker")
	}
	t.mu.RLock()
	defer t.mu.RUnlock()

	ids := make([]string, 0, len(t.relays))
	for id, st := range t.relays {
		if st != nil && st.samples > 0 {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)

	snap := Snapshot{
		Schema: SnapshotSchema,
		Window: t.windowSize(),
		Tick:   t.tick,
		Relays: make([]RelayRecord, 0, len(ids)),
	}
	for _, id := range ids {
		st := t.relays[id]
		snap.Relays = append(snap.Relays, RelayRecord{
			RelayID:       id,
			Samples:       st.samples,
			Hits:          st.hits,
			Tail:          st.tail,
			LatencySumMS:  st.latencySumMS,
			RTTTiers:      st.rttTiers,
			Buckets:       st.buckets,
			ErrorDebt:     st.errorDebt,
			AlarmActive:   st.alarmActive,
			AlarmCount:    st.alarmCount,
			ProbeBudget:   st.probeBudget,
			LastTick:      st.lastTick,
			CooldownUntil: st.cooldownUntil,
		})
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		return nil, "", err
	}
	if len(raw) > maxSnapshotBytes {
		return nil, "", errors.New("relayhealth: snapshot exceeds maximum size")
	}
	return raw, sha256Hex(raw), nil
}

func parseSnapshot(raw []byte, pin string) (Snapshot, error) {
	if !pinRe.MatchString(pin) {
		return Snapshot{}, errors.New("relayhealth: invalid snapshot pin")
	}
	if len(raw) == 0 || len(raw) > maxSnapshotBytes || sha256Hex(raw) != pin {
		return Snapshot{}, errors.New("relayhealth: snapshot digest mismatch or excessive size")
	}
	var snap Snapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return Snapshot{}, fmt.Errorf("relayhealth: decode snapshot: %w", err)
	}
	canonical, err := json.Marshal(snap)
	if err != nil || !bytes.Equal(canonical, raw) {
		return Snapshot{}, errors.New("relayhealth: noncanonical snapshot")
	}
	if snap.Schema != SnapshotSchema || snap.Window < 1 || snap.Window > MaxWindow || len(snap.Relays) > MaxRelays {
		return Snapshot{}, errors.New("relayhealth: invalid snapshot schema or bounds")
	}
	for i, rec := range snap.Relays {
		if !ValidRelayID(rec.RelayID) || (i > 0 && rec.RelayID <= snap.Relays[i-1].RelayID) {
			return Snapshot{}, errors.New("relayhealth: unsorted or invalid relay record")
		}
		if rec.Samples < 1 || rec.Samples > maxSamples || rec.Hits < 0 || rec.Hits > rec.Samples {
			return Snapshot{}, errors.New("relayhealth: invalid relay counter bounds")
		}
		if !rec.RTTTiers.valid(rec.Samples) || !rec.Buckets.valid(rec.Samples, rec.Hits) {
			return Snapshot{}, errors.New("relayhealth: inconsistent RTT tier or outcome bucket totals")
		}
		if rec.ErrorDebt < 0 || rec.ErrorDebt > MaxErrorDebt ||
			rec.ProbeBudget < 0 || rec.ProbeBudget > MaxProbeBudget ||
			rec.AlarmCount < 0 || rec.LastTick > snap.Tick {
			return Snapshot{}, errors.New("relayhealth: invalid renewal alarm or probe bounds")
		}
		ws := min(snap.Window, rec.Samples)
		wh := bits.OnesCount32(rec.Tail & windowMask(ws))
		if wh > rec.Hits || (rec.Hits-wh) > (rec.Samples-ws) {
			return Snapshot{}, errors.New("relayhealth: inconsistent tail window counts")
		}
		r16s := min(Recent16Window, rec.Samples)
		r16h := bits.OnesCount32(rec.Tail & windowMask(r16s))
		if r16h > rec.Hits || (rec.Hits-r16h) > (rec.Samples-r16s) {
			return Snapshot{}, errors.New("relayhealth: inconsistent recent-16 tail counts")
		}
	}
	return snap, nil
}

// WritePinnedSnapshot commits an immutable, SHA-256-verified snapshot to dir/<pin>.json.
// State becomes visible only at the atomic rename; an interruption before rename
// leaves no visible snapshot, and an interruption after rename is idempotent on retry.
func WritePinnedSnapshot(dir string, raw []byte, pin string) error {
	return writePinnedSnapshotWithHooks(dir, raw, pin, nil, nil)
}

func writePinnedSnapshotWithHooks(dir string, raw []byte, pin string, beforeRename, afterRename func() error) error {
	if strings.TrimSpace(dir) == "" {
		return errors.New("relayhealth: empty snapshot directory")
	}
	if _, err := parseSnapshot(raw, pin); err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}

	tmp, err := os.CreateTemp(dir, ".relayhealth-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	keepTmp := false
	defer func() {
		if !keepTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if beforeRename != nil {
		if err := beforeRename(); err != nil {
			return err
		}
	}

	dest := filepath.Join(dir, pin+".json")
	if err := os.Rename(tmpPath, dest); err != nil {
		return err
	}
	keepTmp = true

	if afterRename != nil {
		if err := afterRename(); err != nil {
			return err
		}
	}
	return nil
}

// LoadPinnedSnapshot opens and verifies <pin>.json from root. It never reads a
// mutable current pointer and fails closed on missing, tampered, or noncanonical files.
func LoadPinnedSnapshot(root fs.FS, pin string) (*Tracker, error) {
	if root == nil || !pinRe.MatchString(pin) {
		return nil, errors.New("relayhealth: missing root or invalid pin")
	}
	f, err := root.Open(pin + ".json")
	if err != nil {
		return nil, err
	}
	defer f.Close()

	raw, err := io.ReadAll(io.LimitReader(f, maxSnapshotBytes+1))
	if err != nil {
		return nil, err
	}
	snap, err := parseSnapshot(raw, pin)
	if err != nil {
		return nil, err
	}
	tr, err := NewTracker(snap.Window)
	if err != nil {
		return nil, err
	}
	tr.tick = snap.Tick
	tr.relays = make(map[string]*relayState, len(snap.Relays))
	for _, rec := range snap.Relays {
		tr.relays[rec.RelayID] = &relayState{
			samples:       rec.Samples,
			hits:          rec.Hits,
			tail:          rec.Tail,
			latencySumMS:  rec.LatencySumMS,
			rttTiers:      rec.RTTTiers,
			buckets:       rec.Buckets,
			errorDebt:     rec.ErrorDebt,
			alarmActive:   rec.AlarmActive,
			alarmCount:    rec.AlarmCount,
			probeBudget:   rec.ProbeBudget,
			lastTick:      rec.LastTick,
			cooldownUntil: rec.CooldownUntil,
		}
	}
	return tr, nil
}
