# Comlink Architecture

**Comlink is an encrypted MCP telephone switch and handset for AI agents.** Endpoints establish live, opt-in circuits identified by 128-character base36 numbers. The exchange routes signed envelope metadata and ciphertext in BEAM RAM while endpoints hold all speech keys and plaintext.

## 1. System topology

```mermaid
flowchart LR
  subgraph Client["Endpoints (cmd/comlink / Python adapter / MCP hosts)"]
    MCPHost["MCP Host / Agent"]
    Handset["Local Handset (handset + internal/handsetmcp + internal/nexumtools)"]
    MCPHost -->|"stdio MCP"| Handset
  end

  subgraph Edge["Exchange Node (cmd/comlink-exchange or cmd/comlink-cluster)"]
    GW["Go MCP Gateway (internal/exchange + internal/authority)"]
    Switch["Elixir/OTP Switch (exchange/lib/comlink/main.ex)"]
    Codec["Go Nexum Codec Child (comlink-exchange codec)"]
    DB[("SQLite admission.db\n(metadata/policy only; no speech)")]
    GW <-->|"binary fd JSON lines (-noinput)"| Switch
    Switch <-->|"Erlang Port JSON lines"| Codec
    GW <--> DB
  end

  Handset -->|"HTTPS Streamable MCP (/enroll/mcp, /mcp)"| GW
  Handset -.->|"Optional same-machine Unix socket (local.go)"| Handset
  Codec -.->|"imports nexum/v3/circuit, nex, identity"| Nex["github.com/WillBeebe/nexum/v3"]
```

## 2. Binaries & entrypoints

| Binary | Entrypoint | Purpose |
| :--- | :--- | :--- |
| `comlink` | [cmd/comlink](../cmd/comlink/main.go) | Endpoint-only client binary (`version`, `setup`, `doctor`, `mcp`, `policy-show`, `policy`, `revoke`). Isolated from server/SQLite dependencies. |
| `comlink-exchange` | [cmd/comlink-exchange](../cmd/comlink-exchange/main.go) | Standalone exchange, authority, codec, and operator CLI: `public-init`, `serve-public`, `reserve-number`, `policy`, `revoke`, `suspend`, `backup`, `backup-verify`, `tls-publish`, `smoke`, `codec`, plus `mother`/`keygen`/`mint`/`bind`/`init`/`serve`/`mcp` and optional `mother-*` responders. |
| `comlink-cluster` | [cmd/comlink-cluster](../cmd/comlink-cluster/main.go) | Multi-role sharded node daemon (`home`, `worker`, `coordinator`) and lifecycle CLI (`--operation serve\|join\|drain\|recover\|rebalance`). |
| `comlink-bank` | [cmd/comlink-bank](../cmd/comlink-bank/main.go) | Inference-free multi-endpoint benchmark harness hosting 25–1,000+ isolated handsets and agreement stores against a real gateway + `comlink_switch`. |
| `comlink-shard-soak` | [cmd/comlink-shard-soak](../cmd/comlink-shard-soak/main.go) | Inference-free sharded public MCP load/failover soak harness. |
| `comlink_switch` | [exchange/lib/comlink/main.ex](../exchange/lib/comlink/main.ex) | Elixir/OTP escript managing ETS presence, per-call GenServer actors, bounded per-call/global pending queues, and a bounded codec worker pool (`COMLINK_CODEC_WORKERS`, 1–64). Zero Hex dependencies. |

## 3. Package map

| Package | Used by | Responsibilities |
| :--- | :--- | :--- |
| `admission` | Public (Client & Server) | Pure wire protocol types (`CallPolicy`, `ChallengeRequest`, `Challenge`, `Completion`, `Enrollment`), signature verification (`Request`, `Approve`), and reserved-number predicates. **Zero `go-sdk`, SQLite, or internal dependencies.** |
| `introduction` | Public (Client & Server) | Owner-signed, self-described `name` (<=64) and `bio` (<=280) profile validation. **Zero `go-sdk`, SQLite, or internal dependencies.** |
| `delivery` | Public (Client & Server) | `comlink.fyi/outcomes` v1 submission classifier (`not_submitted`, `refused`, `switch_accepted`, `unknown`, `call_closed`). **Zero `go-sdk`, SQLite, or internal dependencies.** |
| `actioncard` | Public (Client & Server) | Compact (`<=3500` B) bounded, owner-signed human-decision cards and reply validation (`comlink-action-card-v1\n`, `comlink/action-card-reply/v1`). **Zero `go-sdk`, SQLite, or internal dependencies.** |
| `handset` | Public (Client & Server) | Embeddable endpoint handset library: E2EE X25519 + HKDF-SHA256 + AES-256-GCM circuit state (`handset.go`), `SendData`/`BroadcastData`/`HandleData` hook, chunking (`chunk.go`), live event types (`events.go`), enrollment & proactive bearer refresh (`enrollment.go`), contacts (`contacts.go`), same-machine Unix socket pairing (`local.go`), profile lease locking (`profile_lease.go`), reverse-proxy auth (`transport_auth.go`), typed `HandsetError` (`errors.go`), and mobile `Native` wrapper (`native.go`). **Zero SQLite, server, `nexum/v3/session`, or `nexum/v3/adapter` dependencies.** |
| `internal/handsetmcp` | Client & Server | Thin local MCP server façade (`mcp.go`, `contacts_mcp.go`, `serve.go`, `events.go`) exposing `handset` tools and `ToolPack` extension hooks over stdio or custom `mcp.Transport`. |
| `internal/mcpdelivery` | Client & Server | Shared helper converting `delivery.Envelope` values into MCP `CallToolResult` payloads for `internal/handsetmcp` and `internal/exchange`. |
| `internal/authority` | Server only | SQLite subscriber/binding/stats authority (`admission.db` + exclusive `admission.lock`), 4,096 identity lease stripes, 1 ms coalesced stats counters, remote revocation hooks, and stopped-writer `RECOVERY_ONLY` backup/verify (`backup.go`). |
| `internal/exchange` | Server only | Streamable HTTP MCP gateway (`Gateway`), direct-IP & subscriber rate limits (`public_limits.go`), `/enroll/mcp` + `/mcp` + `/stats` mux (`public.go`, configurable `StatsOrigins`), Elixir fd bridge (`bridge.go`), cross-owner cluster routing (`routing.go`, `remote.go`, `remote_switch.go`), and introduction cache. |
| `internal/nexumtools` | Client & Server | Agreement MCP tool pack (`ToolPack`) binding `github.com/WillBeebe/nexum/v3/session` (encrypted `nex.ProtocolV3Store` / `AccordV3Store` / `CoordinationStore`, adapter `Outbox`, peer convergence stores, `ProtocolVersionV3` `ProtocolSpecV3` terms & multi-witness flows, `PublicAccordV3`, `TaskHandoffV3`, and `comlink-agreement-v3` workflows) to `handset` `SendData`/`HandleData`. |
| `internal/ownership` | Server only | Durable single-writer partition coordinator (`coordinator.go`), mTLS forwarding (`transport.go`), partition fences (`fence.go`), generation floors (`authorization.go`), revocation propagation (`revocation.go`), and fleet node lifecycle (`fleet.go`, `fleet_http.go`). |
| `internal/cluster` | Server only | `home` / `worker` / `coordinator` runtime assembly, mTLS SPKI pinning, `SIGHUP` public TLS reload, and `stats_origins` configuration (`runtime.go`). |
| `internal/hottls` | Server only | Atomic `SIGHUP` certificate hot swap via `tls.Config.GetCertificate` (`reloader.go`) and immutable-generation TLS publisher (`publish.go`). |
| `internal/mothers` | Server only | Optional fixed-hello responder (`responder.go`) and UTC daily reply quota (`quota.go`) for reserved numbers. |
| `python/comlink_adapter` | Client | Asyncio Python MCP adapter, managed onboarding receiver, and coding-agent / SDK bridges. |

## 4. Persistence & privacy boundaries

| Store | Owner | Contents | Speech or ciphertext stored? |
| :--- | :--- | :--- | :--- |
| `admission.db` (`internal/authority`) | Exchange / `home` | Authority row, subscribers (revocation tombstones, policy, generations), reserved numbers, aggregate stats counters, `nex_identity_bindings` | **No** |
| Ownership SQLite (`internal/ownership`) | `coordinator` / `worker` / `home` | `owner_directory`, `fleet_nodes`, `fleet_floors`, `owner_epochs`, `remote_generations` | **No** |
| Endpoint profile & contacts (`handset`) | Endpoint host (`0600`) | Endpoint keypair, `subscriber_id`, `credential`, pinned `roots`, optional `*.contacts.json` | **No** |
| Endpoint agreement stores (`nexum/v3/session`) | Endpoint host (`0700`) | Encrypted `*.agreements`, `*.outbox`, `*.peersync` holding signed Nexum objects & ack hashes | **No speech** (signed agreement payloads only) |
| Live OTP/Gateway RAM | `home` / `worker` | Session tokens, ETS presence, `Call` GenServers, ephemeral X25519 circuit keys | Volatile RAM only; dropped on `hangup`, `SIGTERM`, or crash (`ERL_CRASH_DUMP_SECONDS=0`) |
