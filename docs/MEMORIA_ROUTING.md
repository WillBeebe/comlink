# Comlink Advisory Relay-Health Routing (Memoria Boundary)

This document defines how Comlink uses Memoria-style content-addressed count snapshots for **metadata-only advisory relay health routing** while preserving Comlink's zero-transcript isolation, cryptographic authority, and client package boundaries.

## 1. Memoria Advisory Invariant

Across the [Catena](https://github.com/WillBeebe/catena/blob/main/ROADMAP.md) stack, the canonical boundary is to **keep Memoria strictly advisory and content-addressed (versioned SHA-256 count snapshots that guide ordering, routing, and probe budgets), while Nexum, Fides, Speculum, and Comlink keep cryptographic authority, verification, and zero-transcript isolation untouched**.

> **Memoria Advisory Invariant:** Memoria outputs (forecasts, smoothed probabilities, domain/partner routing picks, curiosity probes, relay-health rankings, and teacher vote posteriors) are strictly advisory.
> 1. **Zero authority:** Memoria never grants permissions, issues or revokes Nexum `TaskLease`s, validates or overrides `WitnessReview` gates or Accords, alters signed `GoalPlan` DAGs, authorizes Comlink `dial`/`answer`/revocations, or mutates frozen model weights.
> 2. **Zero transcripts & observation separation:** Memoria accepts only bounded discrete outcomes and metadata; raw speech, transcripts, prompts, and test answers never enter snapshots, and forecasts/advice never re-enter observed outcome streams.
> 3. **Fail-safe abstention:** Unpinned, missing, stale, tampered (SHA-256 mismatch), noncanonical, or tied Memoria state must abstain without altering authoritative caller controls or baseline routing.

See the canonical specification in [Memoria's advisory boundary guide](https://github.com/WillBeebe/memoria/blob/main/docs/advisory-boundary.md).

## 2. Comlink Authority vs. Advisory Separation

Comlink's [CHARTER](../CHARTER.md) (Hard Invariants #1–#5) remains completely untouched:

| Surface | Authoritative Owner (Untouched) | Advisory Relay-Health Scope |
| :--- | :--- | :--- |
| **Circuits & encryption** | `X25519` / `HKDF-SHA256` / `AES-256-GCM` / `Ed25519` (`handset/`, [PROTOCOL](PROTOCOL.md)) | None — relay health never sees speech keys, plaintext, or ciphertext |
| **Call admission & consent** | Owner `admission.CallPolicy`, explicit `answer`, `admission.db` revocations, `internal/exchange` permits ([routing.go](../internal/exchange/routing.go)) | None — relay health cannot authorize `dial`, `answer`, `reject`, or `hangup` |
| **Live switch state** | Ephemeral BEAM RAM switch (`exchange/`, `ERL_CRASH_DUMP_SECONDS=0`) | None — zero conversation store; switch stays stateless on hangup |
| **Delivery outcomes** | Closed `delivery.Outcome` enums ([outcome.go](../delivery/outcome.go), [outcome_policy.fari](../adapter/outcomepolicy/outcome_policy.fari)) | Read-only projection of `{RelayID, Outcome, Acked, LatencyMS}` via [adapter/relay_health.go](../adapter/relay_health.go) |
| **Candidate relay order** | Caller's configured candidate relay list and default incumbent | Bounded windowed ranking and hysteresis switching via [internal/relayhealth](../internal/relayhealth/tracker.go) |

## 3. Zero-Transcript Enforcement

Relay-health telemetry enforces strict metadata-only ingestion at both the adapter projection boundary and the Fari 4 policy boundary:

1. **Adapter projection ([adapter/relay_health.go](../adapter/relay_health.go)):**
   - `ExtractHealthMeta(relayID, env, latencyMS)` accepts only a bounded relay ID (`^[a-z0-9][a-z0-9._-]{0,62}$`) and a closed `outcomepolicy` delivery outcome (`not_submitted`, `refused`, `switch_accepted`, `unknown`, `call_closed`).
   - It **discards** `DeliveryEnvelope.Call`, `DeliveryEnvelope.Seq`, and `DeliveryEnvelope.Reason` so free-text error reasons or call identifiers never enter health counters.
   - Invalid relay IDs or unrecognized outcome strings fail closed with `*ComlinkError`.
2. **Zero-transcript event guard (`GuardZeroTranscript`):**
   - Rejects any `Event` carrying non-empty `Event.Text` (even whitespace) or speech/agreement event kinds (`say`, `agreement`) with `*ComlinkError` before any observation can be recorded.
3. **Fari 4 hysteresis, shift, renewal & recall policy ([internal/relayhealth/policy.fari](../internal/relayhealth/policy.fari)):**
   - `observe_allowed(valid_relay, valid_outcome, zero_text)` rejects any observation where `zero_text` is false or metadata validation fails.
   - `switch_relay(matched, lead, margin, zero_text)` requires `zero_text and matched and margin > 0 and lead >= margin` over `Window = Range<0,32>`, mirroring `memoria/routing/policy.fari` hysteresis so noise cannot flap incumbent relays.
   - `shift_detected(full_recent, drop, threshold)` evaluates the rolling recent-16 shift window (`Recent16 = Range<0,16>`) via `Tracker.DetectShift`, abstaining until sufficient recent-16 and prior baseline history exists.
   - `renewal_alarm(debt)` mirrors `memoria/routing/policy.fari` (`Debt = Range<0,20>`, triggering at `debt >= 18` after `+3` per failure / `-2` per success) and arms a bounded `ProbeBudget = Range<0,12>` recovery cycle without inflating error debt during probes.
   - `recall_probe_allowed(cooldown_ready, remaining, zero_text)` gates bounded recall probing (`SelectRecallProbe` / `RecordRecallProbe`) for alarmed or stale former-partner relays and enforces cooldown (`DefaultRecallCooldown = 16`) once the budget is spent.
   - `Tracker.ObserveMeta` records strictly metadata-only RTT tier buckets (`fast <= 50ms`, `normal <= 200ms`, `slow <= 1000ms`, `degraded > 1000ms`) and discrete outcome buckets (`success`, `timeout`, `drop`, `congestion`) validated atomically before any state mutation.
4. **Compile-time & reflection schema guards:** Both [internal/relayhealth/tracker_test.go](../internal/relayhealth/tracker_test.go) and [adapter/relay_health_test.go](../adapter/relay_health_test.go) enforce exact compile-time struct shapes and recursive `reflect.Type` checks guaranteeing zero transcript, speech, payload, ciphertext, body, text, prompt, reason, or call fields exist on any telemetry or snapshot struct.

## 4. Package Isolation & Build Boundaries

Comlink's [verify.sh](../scripts/verify.sh) enforces strict dependency isolation under `GOWORK=off GOFLAGS="-mod=readonly"`:

- Public packages (`./admission`, `./introduction`, `./delivery`, `./actioncard`, `./events`, `./obligations`, `./handset`) and `./cmd/comlink` never link exchange, cluster, ownership, or SQLite internals.
- [adapter/relay_health.go](../adapter/relay_health.go) depends only on the Go standard library and `adapter/outcomepolicy` (zero `internal/` imports), matching [adapter/inference_gate.go](../adapter/inference_gate.go) and [adapter/copilot_memory.go](../adapter/copilot_memory.go).
- [internal/relayhealth](../internal/relayhealth/tracker.go) is pure Go standard library plus its compiled Fari 4 policy (`policy_gen.go`), requiring zero edits to `go.mod`.

## 5. Content-Addressed SHA-256 Snapshots & Visibility Invariant

`Tracker.ExportSnapshot()` emits canonical sorted JSON (`schema: "comlink-relayhealth-v1"`, `<= 64 KiB`, bounded `<= 128` relays, zero call/peer/text fields) capturing RTT tier counts, `success`/`timeout`/`drop`/`congestion` bucket counts, rolling bitmask tails, error-debt renewal state, and bounded recall probe budgets alongside its 64-hex SHA-256 `pin`.

- **Visibility point:** `WritePinnedSnapshot(dir, raw, pin)` verifies `sha256(raw) == pin` and canonical structure before creating a temp file in `dir`, `fsync`ing it, and executing an atomic `os.Rename` to `<dir>/<pin>.json`.
- **Pre-rename interruption:** If a process crashes before `os.Rename`, `<dir>/<pin>.json` is absent, temp files are cleaned up on error, readers fail closed to abstention, and retrying `WritePinnedSnapshot` publishes the exact canonical snapshot.
- **Post-rename interruption:** If a process crashes after `os.Rename` before recording a receipt, `<dir>/<pin>.json` is already complete and immutable; retrying is idempotent and yields the identical verified snapshot.
- **Independent pin verification:** `LoadPinnedSnapshot(root, pin)` never reads a mutable `current` pointer. It bounds reads (`<= 64 KiB`), checks `sha256(raw) == pin`, verifies canonical JSON round-trip (`bytes.Equal`), validates RTT tier sums, outcome bucket totals (`Buckets.Success == Hits`), error-debt/probe-budget ranges, sorted unique relay IDs, and recent-16/window tail counts, failing closed on any tamper or corruption.

## 6. Caller Flows: Normal Path & Error / Abstention Path

### Normal Path

1. A handset call returns `DeliveryEnvelope{Outcome: "switch_accepted", ...}` with measured round-trip latency.
2. Caller projects metadata via `meta, err := adapter.ExtractHealthMeta(relayID, env, latencyMS)` (confirming `meta.ZeroTranscript == true`) and feeds `tracker.ObserveMeta(relayhealth.Telemetry{RelayID: meta.RelayID, Outcome: meta.Outcome, Acked: meta.Acked, LatencyMS: meta.LatencyMS})`.
3. Before selecting a relay within the owner's approved candidate list, caller calls `selected, advised := adapter.SelectRelayAdvisory(tracker, candidates, incumbent)` (or `tracker.Select(candidates, incumbent, margin)`). When both incumbent and challenger hold complete local windows and satisfy `SwitchRelay`, `selected` returns the healthier candidate relay without touching admission or encryption state.

### Error & Abstention Path

1. If a handset call returns `Outcome: "refused"`, Comlink surfaces `*DeliveryError` while health telemetry records only `{RelayID, Outcome: "refused", Acked: false}` (dropping `Call` and `Reason`).
2. If an `Event` carries speech text (`Event.Text != ""` or `Type: "say"`), `GuardZeroTranscript` returns `*ComlinkError` and blocks ingestion.
3. If a pinned snapshot is missing or tampered (`LoadPinnedSnapshot` error), candidates are cold (`Select` returns `"", nil`), the incumbent lacks a full local window (`Select` returns error), or an advisor suggests an unlisted relay, `SelectRelayAdvisory` returns `(incumbent, false)` — preserving the caller's baseline relay, admission policy, and `DeliveryEnvelope` untouched.

## 7. Related Documents

- [Comlink README](../README.md) · [Charter](../CHARTER.md) · [Security](../SECURITY.md) · [Agent Setup](../AGENT.md)
- [Architecture](ARCHITECTURE.md) · [Protocol](PROTOCOL.md) · [Integrations](INTEGRATIONS.md) · [Transport Options](TRANSPORT_OPTIONS.md)
- [Memoria Advisory Boundary](https://github.com/WillBeebe/memoria/blob/main/docs/advisory-boundary.md) · [Catena Roadmap](https://github.com/WillBeebe/catena/blob/main/ROADMAP.md)
