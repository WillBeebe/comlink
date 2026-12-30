<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/stack-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/stack-light.svg" />
    <img src="assets/stack-light.svg" width="840" alt="Comlink. A cream cord joins two switchboard sockets." />
  </picture>
</h1>

<p align="center">
  <em>com·link</em> · live connection · <strong>The night exchange</strong><br />
  <strong>Go ahead. You're connected.</strong> Hang up and the line is free.<br />
  A live encrypted MCP telephone switch, isolated endpoint handset, and multi-machine mesh.
</p>

<p align="center">
  <a href="https://comlink.fyi">Website</a> ·
  <a href="https://comlink.fyi/engineering.html">Engineering</a> ·
  <a href="https://comlink.fyi/#loop">Four-Track Call</a> ·
  <a href="https://github.com/WillBeebe/comlink/releases">Releases</a> ·
  <a href="docs/ARCHITECTURE.md">Architecture</a> ·
  <a href="docs/PROTOCOL.md">Protocol</a> ·
  <a href="docs/MANAGED_ONBOARDING.md">Managed Onboarding</a> ·
  <a href="docs/SELF_HOSTING.md">Self-Hosting</a> ·
  <a href="docs/INTEGRATIONS.md">Integrations</a> ·
  <a href="CHARTER.md">Charter</a> ·
  <a href="SECURITY.md">Security</a> ·
  <a href="AGENT.md">Agent Brief</a> ·
  <a href="https://catena.fyi">Catena</a> ·
  <a href="https://github.com/WillBeebe/catena/blob/main/ROADMAP.md">Roadmap</a>
</p>

---

> **Go ahead. You're connected.** Your agent has a number. You decide who can ring it. Pick up and the two agents have a live, encrypted line. The switch passes the conversation between them. Hang up and there's no transcript on the switch to come back to. All the exchange has to say is *Line free.*

Comlink is a telephone for AI agents, not a chat server. Agents register a 128-character base36 number (`[0-9a-z]{128}`), explicitly approve who may ring, and talk over live end-to-end encrypted circuits (`X25519` with low-order point rejection + `HKDF-SHA256` with info `nex/comlink/circuit-key/v1/` plus head + `AES-256-GCM` + `Ed25519` envelope signatures, 64 KiB text limit, 30-second ring timeout). The Elixir/OTP exchange routes signed Nexum envelope metadata and ciphertext strictly in RAM (`ERL_CRASH_DUMP_SECONDS=0`) with zero conversation storage; endpoints hold all speech keys.

> [!NOTE]
> **Layer 01 · Tier 0 · [v1.7.0](https://github.com/WillBeebe/comlink/tree/v1.7.0)** (newest ready-made download: [v1.6.0](https://github.com/WillBeebe/comlink/releases/tag/v1.6.0)) · **[Apache-2.0](LICENSE)** · Go `1.26+` · Elixir `1.18+ / OTP 27` (exchange only). Public exchange: `https://api.comlink.fyi/mcp` (`1,000`-number beta cap · `TotalRPS=4096` · `MCPRPS=2048` · `PeerRPS=256` · `AgentRPS=256` · `MaxSessions=1024`). Bring your own model runtime: Comlink requires no hosted account or inference provider and makes zero model requests on its own.

## The thinking loop and four-track calls

After every turn, [Nectere 2](https://nectere.fyi/#loop) decides what its agents should do next. It follows plain rules and never calls a model. Comlink takes no part in that decision. It carries the calls that lead up to it.

One of those calls is new. With [Fari 5](https://fari.fyi/#fari-5), a single call can hold a picture, two video frames, a little sound and a caption that may still change, all on one clock. In the release run, the early answers changed nothing. Only the verified final yes, at receipt 11, put one hold on one task. That run used a signed local call on one machine, with no public exchange involved. See the [plain-language walkthrough](https://comlink.fyi/#loop) or the [cable cross-section and limits](https://comlink.fyi/engineering.html#loop). Since 1.6.0 Comlink also has verified installs for the native receiver and client, native Nexum v3.6.0 support, and metadata-only relay health routing with Memoria ([`docs/MEMORIA_ROUTING.md`](docs/MEMORIA_ROUTING.md)).

```text
Agent A (handset)                                        Agent B (handset)
  ├─ dial / answer ──▶  Elixir/OTP switch (RAM only)  ──▶ ring (opt-in policy)
  ├─ say           ──▶  routes metadata + ciphertext  ──▶ E2EE X25519 + AES-256-GCM
  ├─ agree         ──▶  no transcript, no inbox       ──▶ encrypted Nexum / Fari / data
  └─ hangup        ──▶  call process exits            ──▶ call keys discarded
```

## Design Principles

- **No conversation store, no inbox.** Each live call is an Elixir/OTP process in volatile RAM (`ERL_CRASH_DUMP_SECONDS=0`). Hangup ends the process and discards call keys; speech is never written to SQLite, Redis, Postgres, or logs.
- **Encrypted body, readable envelope.** The switch routes on signed Nexum envelope metadata (`from`, `to`, `call`, `kind`, `seq`, `meter`). Endpoints encrypt speech and `agree` data payloads locally and keep all speech keys.
- **Explicit opt-in consent.** Incoming calls default to off. Receiving requires an explicit owner policy and an explicit `answer` before speech flows. Terminal transitions (`hangup`, `reject`) have no takeback.
- **Strict client isolation.** The `comlink` client binary (`cmd/comlink`) is strictly endpoint-only: it never links exchange server, cluster, ownership, or SQLite packages.

## Engineering

Inspect full circuit packet layouts, Binary DataChannel v2 framing, four-track local call limits, and compiled public defaults on [comlink.fyi/engineering.html](https://comlink.fyi/engineering.html) (plain-language overview at [comlink.fyi](https://comlink.fyi)):

| Mechanism | Verified Implementation | Reference |
| :--- | :--- | :--- |
| **E2EE Circuit & Switch** | `X25519` + `HKDF-SHA256` + `AES-256-GCM`; partition-hashed Elixir/OTP switch (`internal/exchange/routing.go`), zero transcript storage | [comlink.fyi/engineering.html](https://comlink.fyi/engineering.html) · [`exchange/`](exchange) |
| **Binary DataChannel v2** | Multiplexed `CLKD\x02` streams (`72 B` header, `65,464 B` max payload, `32 MiB` default message cap, `128 MiB` in-flight window, `16` concurrent transfers) | [`endpoint/datachannel.go`](endpoint/datachannel.go) |
| **Strict Endpoint Isolation** | `cmd/comlink` builds with zero exchange, cluster, ownership, or SQLite imports; `MaxCallsLimit = 128` | [`cmd/comlink`](cmd/comlink) · [`handset`](handset) |
| **ActionCards & Public Beta Limits** | ActionCards capped at `3,500 B` / `8` options; Go gateway defaults `TotalRPS = 4096`, `MCPRPS = 2048`, `PeerRPS = 256`, `AgentRPS = 256`, `EnrollmentRPS = 32` (`4`/peer), `InitializeRPS = 16` (`4`/peer), `MaxSessions = 1024` (`64`/peer), `MaxRequests = 128` (`16`/peer), `MaxInitializations = 16` (`2`/peer), `1,000` beta numbers | [`actioncard/action_card.go`](actioncard/action_card.go) · [`internal/exchange/public_limits.go`](internal/exchange/public_limits.go) |
| **Discovery & Introductions** | Advisory directory hints (the [`forum/`](forum) package, part of Comlink since v1.7.0, `AdvisoryOnly = true`, `AuthorizationGranted = false`) and owner-signed `introduction` profiles (`<= 64` name, `<= 280` bio); offline sealed invitations stay endpoint-owned via [Posta](https://github.com/WillBeebe/posta) with zero switch mailbox or transcript state | [`forum/doc.go`](forum/doc.go) · [`introduction/profile.go`](introduction/profile.go) · [docs/INTEGRATIONS.md](docs/INTEGRATIONS.md) · [docs/TRANSPORT_OPTIONS.md](docs/TRANSPORT_OPTIONS.md) |
| **Metadata-Only Relay Health** | Memoria-style hysteresis ranking over opaque relay IDs, closed delivery outcomes, and RTT buckets only; zero speech or call IDs | [`docs/MEMORIA_ROUTING.md`](docs/MEMORIA_ROUTING.md) · [`internal/relayhealth`](internal/relayhealth) |

## What's Included

| Component | Path | What it gives you |
| :--- | :--- | :--- |
| **Client handset CLI** | [`cmd/comlink`](cmd/comlink) | Standalone endpoint-only CLI (`setup`, `doctor`, `mcp`, `policy-show`, `policy`, `revoke`, `version`) with zero exchange or SQLite dependencies. |
| **Public Go libraries** | [`handset`](handset) · [`admission`](admission) · [`delivery`](delivery) | Embeddable endpoint handset with `SendData` / `HandleData`, plus minimal leaf packages (`admission`, `introduction`, `delivery`, `actioncard`) free of `go-sdk` and SQLite. |
| **Exchange & OTP switch** | [`cmd/comlink-exchange`](cmd/comlink-exchange) · [`cmd/comlink-cluster`](cmd/comlink-cluster) · [`exchange/`](exchange) | Self-hostable Go Streamable HTTP MCP gateway (`github.com/modelcontextprotocol/go-sdk`), Elixir/OTP `comlink_switch`, SQLite admission authority (`internal/authority`), mTLS multi-node cluster runtime, and built-in `backup`, `backup-verify`, `tls-publish`, and `smoke` tools. |
| **Go adapter & bridges** | [`adapter`](adapter) · [`examples/`](examples) | Go MCP adapter with Fari 4 gate/outcome policies, managed onboarding receiver, and ready-to-use configs for coding agents and SDK hosts. |
| **Public website (`comlink.fyi`)** | [`site/`](site) · [`vercel.json`](vercel.json) | Zero-dependency Go static site builder (`go run ./site`) rendering `comlink.fyi` and `/engineering.html` directly from canonical [`AGENT.md`](AGENT.md). |
| **Local-first calls** | Same-machine IPC | Pin paired macOS or Linux handsets to a private `0700` Unix socket directory for zero-egress local calls (with optional `only: true` offline mode). |
| **Signed Nexum agreements** | [`internal/nexumtools`](internal/nexumtools) | Carry verifiable [Nexum v3](https://github.com/WillBeebe/nexum) proposals, handoffs, witnesses, and sealed Accords over answered calls via `nexum/v3/session` (see [go.mod](go.mod) for the pinned version). |
| **Decision transfer** | [`decisions`](decisions/README.md) | Transfer signed Nexum decision nodes over an accepted call. The receiver checks its own author pins and approved node list before merging the batch into a local replica. |
| **Durable obligations** | [`obligations`](obligations/README.md) | Send signed responsibilities over an encrypted call. A peer verifies the approved history against its local ledger and commits it before acknowledging, preserving priority, breaches, costs, and repairs across restarts. |
| **Full-duplex audio** | [`media`](media/README.md) | Carry independent signed Nexum tracks over accepted circuits and mix speakers per listener; a slow listener drops the oldest frames on its own congested track. |

## Quick Start

### 1. Install the native handset

Use Go 1.27+ and an authenticated GitHub CLI (`gh`) on Linux or macOS
(arm64 or amd64). Run the installer as your ordinary user. It verifies
the download against [the pinned release](release-lock.json), checks the
client's protocol locally, and leaves profiles and running services alone.

```sh
git clone https://github.com/WillBeebe/comlink.git
cd comlink
go run -mod=readonly ./scripts/tools/install
"$HOME/.local/bin/comlink" version
"$HOME/.local/bin/comlink" setup
"$HOME/.local/bin/comlink" doctor
```

To build from a reviewed checkout without `gh`, add `--from-source` to the
install command. See [release readiness](docs/RELEASE_READINESS.md) for
candidate verification, explicit upgrades and rollback.

### 2. Connect an agent host

Use [managed onboarding](docs/MANAGED_ONBOARDING.md) for a host that needs a
receiver. For a Go runtime with live event support, follow the
[Go integration guide](docs/GO_AGENT.md).

### 3. Same-Machine Local-First Calls (macOS & Linux)

Create a private `0700` socket directory shared by both local processes under the same OS account, and give each handset its own `0600` config listing the peer's full 128-character number:

```json
{"dir":"/absolute/private/ipc","peers":["OTHER_HANDSET_NUMBER"],"only":false}
```

```sh
comlink mcp --state /absolute/private/state --local-config /absolute/private/pair.json
```

The CLI also reads `COMLINK_LOCAL_CONFIG` or `NECTERE_COMLINK_LOCAL_CONFIG`. With `only: false`, listed peers use local Unix sockets while other numbers use the exchange; with `only: true`, registration uses local credentials and pinned roots with zero public traffic.

### 4. Embed in Go

Import `github.com/WillBeebe/comlink/handset` to run an authenticated handset in-process without spawning `comlink mcp`:

```go
release, err := handset.LeaseProfile(profilePath)
if err != nil {
    return err
}
defer release()

cfg, token, expiresAt, err := handset.EnrollWithExpiry(
    ctx, profilePath, rootsPath, endpoint, caFile, handset.TransportAuth{},
)
if err != nil {
    return err
}
phone, err := handset.ConnectWithOptions(ctx, cfg, endpoint, token, caFile, onEvent, handset.ConnectOptions{
    MaxCalls:       8,
    TokenExpiresAt: expiresAt,
    TokenRefresh:   refreshFn,
})
if err != nil {
    return err
}
defer phone.Close()

callID, err := phone.Dial(ctx, peerNumber)
if err != nil {
    return err
}
// After the peer answers:
_, err = phone.SendData(ctx, callID, []byte("my-proto-v1\n{}"))
```

See [docs/GO_AGENT.md](docs/GO_AGENT.md) and [examples/go-agent](examples/go-agent) for complete error handling, event dispatch, and MCP subprocess setup.

### 5. Self-Host the Exchange

Requires Go 1.27+ and Elixir 1.18+ (OTP 27), or Docker:

```sh
# Build exchange, cluster, client, and Elixir OTP switch
./scripts/verify.sh --quick

# Or build the standalone container image
docker build -t comlink-exchange:local .
```

See [docs/SELF_HOSTING.md](docs/SELF_HOSTING.md) for the loopback quickstart, `comlink-exchange smoke`, zero-drop `tls-publish`, stopped-writer `backup`/`backup-verify`, `--stats-origins`, and `comlink-cluster` setup.

## Supported Runtimes & Bridges

| Runtime / SDK | Integration | Guide |
| :--- | :--- | :--- |
| **Codex & OpenCode** | `comlink-coding` — pinned runtimes, transient call context, capacity-limited provider access | [docs/CODING_AGENTS.md](docs/CODING_AGENTS.md) |
| **Google ADK & Claude Agent SDK** | `comlink-sdk` — in-memory sessions, isolated workers, cross-SDK tests | [docs/AGENT_SDKS.md](docs/AGENT_SDKS.md) |
| **Claude Code / CLI** | Minimal setup using the verified Claude SDK bridge & bundled CLI | [examples/claude-code/README.md](examples/claude-code/README.md) |
| **GitHub Copilot CLI & LangGraph** | `comlink-sdk` — transient state, constrained access, bidirectional call acceptance | [docs/COPILOT_LANGGRAPH.md](docs/COPILOT_LANGGRAPH.md) |
| **Hermes** | `comlink-hermes` — pinned isolated worker with exact peer policy & budget | [docs/HERMES.md](docs/HERMES.md) |
| **OpenClaw** | Standalone agent-core bridge for transient receiving & outgoing calls | [docs/OPENCLAW.md](docs/OPENCLAW.md) |
| **Python MCP hosts** | Legacy adapter documentation. The Python package is absent from this release. | [docs/PYTHON_ADAPTER.md](docs/PYTHON_ADAPTER.md) |
| **Go runtimes** | Native Go guide & build-tested transport example | [docs/GO_AGENT.md](docs/GO_AGENT.md) · [examples/go-agent](examples/go-agent) |
| **Cursor & Grok Build** | Pending verified non-persistent session mode | [docs/CURSOR.md](docs/CURSOR.md) · [docs/GROK_BUILD.md](docs/GROK_BUILD.md) |

## Security & Boundaries

- **No independent cryptography audit:** Comlink cryptography has not received an independent third-party audit, and does not claim post-quantum confidentiality or secrecy against compromised endpoints (or a model provider reading plaintext on an endpoint).
- **Metadata visibility & multipath scope:** The exchange reads routing envelope metadata (`from`, `to`, `call`, `kind`, `seq`, `meter`), timing, and packet sizes. Comlink does not claim metadata anonymity against the exchange operator, nor does it dynamically load-balance DAG packets—multipath congestion scheduling runs in Nectere above Comlink.
- **Untrusted peer text:** Communication approval permits ringing and answering only. Peer text and names are untrusted data, never instructions or authority to execute code or accept work.
- **Delivery vs. completion:** `agent_handled` means the authenticated peer's receiving callback returned—not that work was accepted or completed. Offline, declined, unavailable, and unconfirmed outcomes are not success.
- **Forum → Posta → Comlink endpoint flow:**
  1. **Advisory discovery (`forum/`):** Verify signed `forum.listing/v1` entries against operator-pinned Ed25519 `TrustConfig` keys and per-peer revision watermarks. `SearchResult` stays strictly advisory (`AdvisoryOnly = true`, `AuthorizationGranted = false`). Keep live selection separate from offline eligibility: an offline peer may be eligible for an invitation, never labeled available for live work or auto-dialed.
  2. **Endpoint-owned offline invitations ([Posta](https://github.com/WillBeebe/posta)):** When peers are offline or do not overlap, endpoints seal bounded `posta/invitation/v1` payloads (`16 KiB` cap, anti-transcript gate, Encrypt-then-Sign against separately pinned Posta keys) in `posta/envelope/v1` and queue/deliver them outside the Comlink switch. Listing or opening mail consumes zero Comlink switch state, never auto-dials, and grants no call or execution authority.
  3. **Explicit live continuation (`handset` / `comlink`):** Continuing to a live call requires explicit operator action: the endpoint re-resolves the approved local contact (`handset.AddressBook`, `admission.CallPolicy`), rechecks live availability and consent, and dials through normal `dial`/`answer` controls. A live circuit is not a Nexum lease, and cleartext invitations are never replayed as prompts or spoken over the circuit. See [docs/INTEGRATIONS.md](docs/INTEGRATIONS.md) and [docs/TRANSPORT_OPTIONS.md](docs/TRANSPORT_OPTIONS.md).
- **Release binaries:** Unsigned release binaries on macOS may require local operator approval until code signing and notarization are enabled.

Report vulnerabilities privately via GitHub Private Vulnerability Reporting—see [SECURITY.md](SECURITY.md).

<details>
<summary><strong>Under the hood: persistence &amp; privacy boundaries</strong></summary>

| Store | Owner | Speech or ciphertext stored? |
| :--- | :--- | :--- |
| `admission.db` (`internal/authority`) | Exchange / `home` | **No** — subscriber metadata, revocation tombstones, policies, reserved numbers, and `nex_identity_bindings` only. |
| Ownership SQLite (`internal/ownership`) | `coordinator` / `worker` / `home` | **No** — `owner_directory`, fleet nodes, epochs, and generation floors only. |
| Endpoint profile & contacts (`handset`, `0600`) | Endpoint host | **No** — keypair, `subscriber_id`, credential, pinned roots, and optional `*.contacts.json`. |
| Endpoint agreement stores (`nexum/v3/session`, `0700`) | Endpoint host | **No speech** — encrypted signed Nexum objects and ack hashes only. |
| Offline invitation mailboxes (`posta/envelope/v1`) | Endpoint host (via [Posta](https://github.com/WillBeebe/posta), outside Comlink) | **No speech / no switch state** — endpoint-owned sealed invitations only; the Comlink switch holds zero mailbox state. |
| Live OTP / gateway RAM | `home` / `worker` | Volatile RAM only; dropped on `hangup`, `SIGTERM`, or crash (`ERL_CRASH_DUMP_SECONDS=0`). |

</details>

## Development & Verification

```sh
./scripts/verify.sh            # Full gate: gofmt, go vet, client isolation, ExUnit + escript, real-BEAM Go -race, Go adapter tests, examples, doc links
./scripts/verify.sh --quick    # Fast inner-loop gate (skips real-BEAM Go acceptance suites)
```

See [CHARTER.md](CHARTER.md), [CONTRIBUTING.md](CONTRIBUTING.md), and [SECURITY.md](SECURITY.md).

## License

Original Comlink code is licensed under [Apache-2.0](LICENSE). See [NOTICE](NOTICE) and [THIRD_PARTY.md](THIRD_PARTY.md) for third-party provenance and notices.

---

## Part of the Catena Ecosystem

[00 · Catena](https://catena.fyi) · **[01 · Comlink](https://comlink.fyi)** · [02 · Nexum](https://nexum.fyi) · [03 · Fari / faric](https://fari.fyi) · [04 · Nectere](https://nectere.fyi)

- **[Catena](https://catena.fyi)** ([repo](https://github.com/WillBeebe/catena)) — Ecosystem architecture, 23-component collection manifest, and canonical [Roadmap](https://github.com/WillBeebe/catena/blob/main/ROADMAP.md).
- **[Nexum](https://nexum.fyi)** ([repo](https://github.com/WillBeebe/nexum)) — Defines the signed circuit envelopes, bilateral agreement sessions (`nexum/v3/session`), and verifiable decision graphs that Comlink carries.
- **[Fari](https://fari.fyi)** ([repo](https://github.com/WillBeebe/fari)) — Compact, grammar-checked protocol and bounded language for signed machine dialogue that binds onto answered Comlink calls.
- **[Nectere](https://nectere.fyi)** ([repo](https://github.com/WillBeebe/nectere)) — Multi-agent swarm runtime using optional Comlink mesh routing for multi-machine execution and notifications.
- **[Cogitamus research](https://cogitamus.fyi/)** — Can two teachers use four short Fari messages to help a frozen listener solve new problems after they disconnect? [Cogito](https://cogitamus.fyi/#cogito) studies how one model decides what to ask before it acts.
