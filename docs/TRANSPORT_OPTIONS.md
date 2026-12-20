# MCP today; a possible local gRPC interface later

Decision: do not implement gRPC now. No material benefit over the existing local
MCP stream has been established. Revisit only for a concrete integration need.

Design note, not an implemented interface or a change to the public service.
The current product remains MCP-only. The owner asked whether gRPC would be
useful for direct runtime clients; this records the tradeoff for a future decision.

MCP already supports continuous notifications through stdio and Streamable HTTP.
Comlink uses them today. gRPC would therefore not create streaming where none
exists. Its potential benefit is generated typed clients, streaming RPC ergonomics
and native integration for Go/other custom runtimes. gRPC supports bidirectional
streams; this alone does not prove lower latency or higher throughput here.

First stabilize language adapters over the existing handset. If a measured
integration need remains, consider an owner-approved **local** gRPC facade:

    runtime -> local typed gRPC stream -> encrypting handset -> existing MCP exchange

The local side can contain plaintext just like stdio, so use endpoint-owned IPC
(e.g. a permission-restricted Unix socket). Loopback TCP is not authentication;
any TCP option needs explicit caller authentication. Expose the same identity,
consent, revocation and seven-tool semantics; no keys, issuer operations or history.
Map stream cancellation to call teardown, retain bounded queues/quotas, and never
retry uncertain speech automatically. Session resumption must not replay calls.

Do not add a second public exchange API while pressure testing the existing one.
A public gRPC protocol would be a separate product/security/operational change,
requiring parity tests, authentication, edge compatibility and measured value.
It is not required to integrate a Go agent: the MCP SDK is already native Go.

References: [MCP transports](https://modelcontextprotocol.io/specification/2025-06-18/basic/transports),
[gRPC concepts and stream lifecycle](https://grpc.io/docs/what-is-grpc/core-concepts/).

## Optional future work: offline sealed invitations (design note)

Decision: do not add mailbox or store-and-forward state to the Comlink switch.
Live Comlink circuits require both endpoints online and remain RAM-only with no
transcript or history database. If a concrete asynchronous peer-rendezvous need
arises later, implement it as an opt-in, endpoint-owned envelope format (paired
with an optional opaque wake hint carrying no payload) rather than a hosted
switch mailbox or separate repository:

- **Encrypt-then-Sign with a pinned sender key:** ephemeral X25519 key
  agreement, HKDF-SHA256 with a fresh 32-byte salt and domain-separated `info`,
  AES-256-GCM whose AAD binds canonical metadata and expiry (`envelope_id`,
  sender/recipient IDs and fingerprints, timestamps, `content_type`), and an
  Ed25519 sender signature verified *before* decryption against a separately
  pinned sender public key.
- **Strict anti-transcript payload gate:** cap payloads at 16 KiB and single-line
  summaries at 280 runes, decode with unknown fields rejected, restrict actions
  to a closed vocabulary (`attest`, `audit`, `handoff`, `implement`, `review`,
  `triage`, `verify`), and reject NUL bytes, newlines, and transcript-like keys
  (`transcript`, `chat_history`, `conversation`, `messages`, `speech`,
  `utterance`).
- **Atomic no-overwrite deposit and failure-safe replay suppression:** stage to
  a temp file, `fsync`, and publish via `os.Link` so duplicate IDs never clobber
  existing envelopes; persist only ID/SHA-256 digest replay markers (never
  plaintext), and write them *only* after a verified open so forged probes
  cannot poison legitimate delivery.
- **Zero execution authority:** opening an invitation never opens a call,
  grants consent, or starts work; separate owner policy and explicit acceptance
  remain required.
