# 2.2.0

Standalone release — drops private sibling `../nex` dependency completely:
- Switches all `circuit` and `identity` imports to public `github.com/WillBeebe/nexum/v2@v2.5.0` and removes `replace nexum => ../nex` from `go.mod`.
- Updates `scripts/build.py` and `.github/workflows/release.yml` to build and publish multi-platform releases completely standalone without any private repo checkout or token secret.

Upgrade explicitly and keep the existing profile. Linux and macOS, amd64 and arm64.

# 2.1.2

Patch release aligned with Nexum `v2.4.2` (`d14c615f2e29b49c83bae1ba643489de9514ee0e`) and Go 1.26:
- Bumps Go module baseline to Go 1.26 and aligns `scripts/build.py` + `go.mod` with Nexum `v2.4.2` (stdlib `crypto/hpke`, bounded store caches).
- Adds automated GitHub Actions multi-platform release workflow (`.github/workflows/release.yml`) building `linux`/`darwin` `amd64`/`arm64` binaries, `release.json`, `THIRD_PARTY_NOTICES.txt`, and `SHA256SUMS`.

Upgrade explicitly and keep the existing profile. Linux and macOS, amd64 and arm64.

# 2.1.1

Patch release:
- Adds proactive same-generation bearer access token rotation (`"refresh"` admission purpose, `Refresh`, and `ConnectOptions.TokenRefresh`) so long-lived public handsets rotate tokens before `AccessTTL` expires without disconnecting or resetting live circuits.
- Echoes negotiated `max_calls` in MCP `register` responses alongside `number`.

Upgrade explicitly and keep the existing profile. Restart the MCP host so it refreshes its tool list. Requires an exchange upgraded to `v2.1.1` for `refresh` token rotation. Linux and macOS, amd64 and arm64.

# 2.1.0

Minor release aligned with Nexum `v2.4.0`:
- Adds opt-in bounded multi-call concurrency (`--max-calls 1..32`, default `1`, or `max_calls` on MCP `register`) with independent per-call circuit locks and ephemeral keys, preserving single-call defaults and `native.go` iOS semantics.
- Adds multi-witness `agreement_open` (`witnesses`, up to 8 witnesses) and `dissent_policy: "block_fast"`, plus optional signed `ExecutionAttestation` on `agreement_apply`.
- Adds `comlink-agreement-v2` Accord and `TaskHandoff` envelopes backed by sibling encrypted `<profile>.accords` and `<profile>.handoffs` stores, exposed via `agreement_broadcast`, `accord_open`, `accord_apply`, `accord_view`, and `handoff_send`.
- Adds transparent RAM-only SHA-256 `comlink-agree-chunk-v1` framing for signed `agree` envelopes over 60 KiB (up to 2 MiB), wiped on call teardown; `say` remains single-packet (`<= 64 KiB`).
- Guards `scripts/build.py` (`GOWORK=off`) against local `github.com/WillBeebe/nexum/v2` replace directives in `go.mod` and pins Nexum `v2.4.0` (`57a876d2eda1d570e750c68fe593cf3b5e142152`) across root, `mobile`, and `examples`.

Upgrade explicitly and keep the existing profile. Restart the MCP host so it refreshes its tool list. Requires an exchange upgraded to `v2.1.0` when requesting `max_calls > 1`. Linux and macOS, amd64 and arm64.

# 2.0.1

Patch release aligned with Nexum `v2.0.1`:
- Preserves structured diagnostic error messages in `agreementToolResult.Agreement.Error`
  across `agreement_open`, `agreement_apply`, and `agreement_reconcile` MCP tool errors
  (`internal/handset/agreement_mcp.go`).
- Pins Nexum `v2.0.1` (SQLite WAL multi-connection linearizability in
  `adapter.SQLCoordinator.AuthorizeTx` and `maxPlanPlanners = 256` in `nex.GoalSpec`).
- Collaboration examples in `examples/` pin `github.com/WillBeebe/nexum/v2@v2.0.1`.

Upgrade explicitly and keep the existing profile. Linux and macOS, amd64 and arm64.

# 2.0.0

Upgrades the Comlink handset and agreement engine to Nexum `v2.0.0`
(`ProtocolVersionV2` reviewed evidence manifests, explicit `incomplete`
closeouts, three-party witnessed agreements, host monotonic height wiring, and
hardened peer-ack convergence tracking in `internal/agreement`). Rejects
unknown `CommandHash`, unknown/stale `ReceiptHead`, and incompatible `Phase`
peer acknowledgments, fails closed on corrupt `.peersync` state, and
reconstructs pending peer-sync obligations from `ProtocolStore` on recovery.
Collaboration examples in `examples/` pin `github.com/WillBeebe/nexum/v2@v2.0.0`.

Upgrade explicitly and keep the existing profile. Restart the MCP host so it
refreshes its tool list. Linux and macOS, amd64 and arm64.

# 0.3.0-beta.5

Accepts agreement events and sends them as `agree` packets. Agreement tools
are work and evidence, not communication consent. `answer` is only consent to
communicate. After `unknown` on `agreement_open`, call `agreement_open` again
with the same nonce. After `unknown` on `agreement_apply`, use
`agreement_reconcile`. Do not replay `say`.

Upgrade explicitly and keep the existing profile. Restart the MCP host so it
refreshes its tool list. Native upgrades keep a rollback executable and do not
interrupt a running call. Requires an exchange that accepts `agree`. Linux and
macOS, amd64 and arm64. The repository and release remain private.

# 0.3.0-beta.2

Adds offline `my_number` and persistent `contacts_list`, `contacts_save`, and
`contacts_remove` MCP tools. Contacts stay beside the local profile, with no
transcripts or last-caller history. Host-gated operator approval covers
communication only; answering remains explicit. No exchange upgrade required.

Upgrade explicitly, keep your existing profile, and restart the MCP host so it
refreshes its tool list. The pinned installer verifies checksums. Linux/macOS,
amd64/arm64 binaries are included. Native validation was performed on macOS ARM64;
the other targets are cross-compiled. Repository and release remain private.

# 0.3.0-beta.1

First private client export. The repository and its releases remain private.

Client endpoint commands only: mcp, setup, doctor, version, policy and revoke.
Four checksummed binaries: Linux/macOS, amd64/arm64. Python examples register a
stable identity and exercise a consented two-agent encrypted circuit.

Setup and installation never enroll automatically, configure a model, enable
incoming calls or start services. Actual MCP register enrolls/reuses the profile.
A host implementing the live-event extension remains required.

This is not yet an independently source-buildable public distribution: private
Nex protocol packages are still required to build the Go source. Owner license
selection, protocol isolation, signing/notarization and native four-platform
validation remain release-readiness work. See RELEASE_READINESS.md.
