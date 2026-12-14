# Contributing to Comlink

Comlink is an encrypted MCP telephone switch and handset for AI agents, built on [Nexum](https://github.com/WillBeebe/nexum). Contributions should preserve Comlink's core invariants: live opt-in circuits, end-to-end encrypted speech with zero exchange conversation storage, and verifiable agreement transport.

## Licensing and contribution terms

Comlink is licensed under [Apache-2.0](LICENSE). Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion is provided under Apache-2.0, as described in section 5 of that license. Contributors retain copyright; no copyright assignment or separate CLA is required.

You must have the right to submit your work under these terms. Preserve third-party licenses, notices, and attribution, and identify the source and license of copied or adapted material. The canonical repository is https://github.com/WillBeebe/comlink.

## Core invariants

- **No conversation store:** Calls live in BEAM RAM (`exchange/`) and die on `hangup`, `SIGTERM`, or crash (`ERL_CRASH_DUMP_SECONDS=0`). Do not persist speech or ciphertext to SQLite or logs.
- **Encrypted body, readable envelope:** The exchange routes on envelope metadata (`from`, `to`, `call`, `kind`, `seq`, `meter`) and forwards ciphertext only. Endpoints hold all speech keys.
- **Client isolation:** `./cmd/comlink` is endpoint-only and must never transitively depend on exchange server, cluster, ownership, or SQLite packages.
- **Provider independence:** Comlink makes no model requests and requires no inference provider account.
- **Terminology:** Use cost, effort, and budget for metering (never "gas").

## Preparing a change

1. For substantial protocol, cryptography, or cluster ownership changes, open an issue to discuss the design before a large patch.
2. Keep patches focused and include regression tests for refusal, replay, revocation, and authorization paths.
3. Run the verification suite before submitting:
   ```sh
   ./scripts/verify.sh
   ```
   Or individually: `gofmt -l cmd internal`, `go vet ./cmd/... ./internal/...`, `(cd exchange && mix test && mix escript.build)`, `go test -race ./...`, and `PYTHONPATH=python python3 -m unittest discover -s tests`.
4. Never commit real credentials, signing keys, host IPs, or operational topology. Use synthetic local fixtures.

## Security reports

See [SECURITY.md](SECURITY.md) — do not open public issues for exploitable vulnerabilities.
