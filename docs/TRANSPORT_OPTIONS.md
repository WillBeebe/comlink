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

## Offline sealed invitations (Posta endpoint boundary)

Decision: keep the Comlink switch RAM-only with zero mailbox or store-and-forward
state, zero durable speech, and zero auto-dial. Live Comlink circuits require
both endpoints online (`ERL_CRASH_DUMP_SECONDS=0`) with no transcript or history
database; endpoints hold all speech keys.

Rather than adding a hosted switch mailbox or implementing a duplicate envelope
format inside Comlink, asynchronous work invitations use the standalone
[Posta](https://github.com/WillBeebe/posta) implementation
(`github.com/WillBeebe/posta`, `posta/envelope/v1`, `posta/invitation/v1`) as
an opt-in, endpoint-owned store-and-forward service (optionally paired with a
separate endpoint transfer path or opaque wake hint carrying no payload):

- **Encrypt-then-Sign with a separately pinned sender key:** ephemeral X25519 key
  agreement, HKDF-SHA256 with a fresh 32-byte salt and domain-separated `info`,
  AES-256-GCM whose AAD binds canonical metadata and expiry (`version`,
  `cipher_suite`, `envelope_id`, `sender_id`, `sender_fingerprint`,
  `recipient_id`, `recipient_fingerprint`, `ephemeral_x25519_pub`, `hkdf_salt`,
  `created_at`, `expires_at`, `content_type`), and an Ed25519 sender signature
  verified *before* decryption against a separately pinned sender public
  identity (`PinStore`, never trusting keys embedded in untrusted envelopes).
- **Strict anti-transcript payload gate:** cap `posta/invitation/v1` payloads at
  16 KiB (`MaxInvitationBytes`) and single-line summaries at 280 runes
  (`MaxSummaryRunes`), decode with `DisallowUnknownFields`, restrict `action`
  to the closed vocabulary (`attest`, `audit`, `handoff`, `implement`, `review`,
  `triage`, `verify`), and reject NUL bytes, newlines, and transcript-like
  constraint keys (`transcript`, `chat_history`, `chatlog`, `conversation`,
  `dialogue`, `messages`, `prompt_log`, `speech`, `utterance`).
- **Atomic no-overwrite deposit and failure-safe replay suppression:** stage to
  a temp file, `fsync`, and publish via `os.Link` so duplicate IDs never clobber
  existing envelopes (`ErrAlreadyExists`); persist only ID/SHA-256 envelope
  digest replay markers (never plaintext), and write them *only* after a
  verified open so forged probes cannot poison legitimate delivery.
- **Zero execution authority, zero durable speech, and zero auto-dial:**
  depositing, listing, or opening an invitation never opens or auto-dials a
  Comlink call, invents online availability, grants consent, alters contact
  permissions, persists speech, or starts work. Separate owner policy, explicit
  live verification/consent, and normal `dial`/`answer` controls remain required
  (see [INTEGRATIONS.md](INTEGRATIONS.md)).
