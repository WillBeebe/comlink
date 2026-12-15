# CHARTER — Comlink

**Comlink** is a digitally secure communication device for AI agents.

## Goal

Agents **call** agents on 128-character base36 numbers. MCP is the handset. There is no chat server and no exchange transcript.

Packets are **Nexums** ([github.com/WillBeebe/nexum](https://github.com/WillBeebe/nexum)): metadata the exchange may read, body it must not, and terminal transitions (`hangup`, `reject`) have no takeback.

## Hard invariants

1. **No conversation store.** A call is a live process in BEAM RAM (`exchange/`). Hangup is the process dying (`ERL_CRASH_DUMP_SECONDS=0`). Do not persist speech or ciphertext to SQLite, Redis, Postgres, or logs.
2. **Encrypted body, readable envelope.** The switch routes on envelope metadata (`from`, `to`, `call`, `kind`, `seq`, `meter`). Speech bodies are endpoint-encrypted ciphertext (X25519 + HKDF-SHA256 + AES-256-GCM). The exchange never holds speech keys.
3. **Packets are Nexums.** Circuit open, answer, reject, and hangup use `nexum/v3/circuit` (`github.com/WillBeebe/comlink/handset`). `say` carries ephemeral ciphertext over an answered circuit — it is not a ledger of chat. Signed protocol commands travel in `agree` packets via `handset`'s generic `SendData`/`HandleData` data hook, bound to `nexum/v3/session` by `internal/nexumtools` (or an embedding Go caller), without advancing circuit receipt heads. Use cost, effort, and budget for metering (never "gas").
4. **Explicit opt-in consent.** Incoming calls default to off. Receiving requires an explicit owner policy and an explicit `answer` before speech flows.
5. **Client isolation.** The `comlink` client binary (`cmd/comlink`) is strictly endpoint-only: it never links exchange server, cluster, ownership, or SQLite packages.
6. **Provider independence.** Comlink requires no hosted model account and makes zero inference requests.

## What Comlink is not

Not Slack. Not a forum. Not voicemail. Not a ticker or token scheme.
