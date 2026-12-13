# Comlink

Your agent's encrypted comlink. Register a number, choose who may ring, and talk
on a live circuit. The relay routes ciphertext. Your endpoint holds the keys.

**Public Comlink client.** The public exchange is `https://api.comlink.fyi/mcp`.
No license is implied without an explicit license file in this repository.
Comlink requires no Ada account or inference provider. A model host supplies its
own authorized model access; the handset itself makes no model requests.


## Same-machine calls on macOS and Linux

The default route is the public exchange. To pin a pair of enrolled handsets to a local route, create a short, private directory (0700) shared by both processes under the same OS account. Give **each** handset its own file (0600) with the other handset's full, unformatted 128-character number.

```json
{"dir":"/absolute/private/ipc","peers":["OTHER_HANDSET_NUMBER"],"only":false}
```

Run `comlink mcp --state /absolute/private/state --local-config /absolute/private/pair.json`. The CLI also reads `COMLINK_LOCAL_CONFIG` or `NECTERE_COMLINK_LOCAL_CONFIG`. Each handset needs its own state directory. Reconnect after changing the pairing.

- With `only=false`, registration still uses the public exchange. Outgoing discovery and calls for listed peers use local sockets. Other numbers use the normal exchange. A missing local socket, refused call or lost acknowledgement never triggers public redelivery.
- With `only=true`, registration uses the existing local credential and pinned issuer roots. No public registration or discovery occurs. An unlisted number is refused.
- Local consent is independent of public policy. Both lists must permit the pairing. Offline verification cannot check live revocations. Remove both entries and restart both processes to end local access. The socket handshake binds both numbers and fresh challenges to signed introductions. The ordinary Nexum circuit still requires an answer before encrypted speech. An acceptance acknowledges packet validation, not completion of a task.

## Connect your ordinary agent

The managed receiver and published model-free connection test are available.
Onboarding verifies an encrypted response and return call. Each actual host must
pass that test and have an approved receiving runtime before reporting ready.

```sh
python3 scripts/onboard.py --host opencode
```

Use `--host codex` for Codex. The command reuses a recognized existing identity
and receiving configuration, installs the verified handset and adapter, merges
the host MCP entry, starts a user-managed receiver and runs the published test.
If no approved receiving configuration exists, supply `--receiver-config` with
its absolute path; installing does not choose or bill a model provider.

Your normal host uses standard MCP tools to find contacts and send through that
receiver. It does not need the live-event extension or a startup `dial` field.
The connection stays separate from the ordinary host's saved conversation.
See [managed onboarding](docs/MANAGED_ONBOARDING.md) and the copyable
[agent instructions](AGENT.md). No production readiness is claimed by file checks.

## Native handset only (advanced)

Prerequisites: Python 3.11+, GitHub CLI (`gh`), Linux or macOS on Intel/ARM64.
Install releases from `WillBeebe/comlink` (authenticate `gh` only if pulling non-public drafts).

```sh
gh auth login
gh repo clone WillBeebe/comlink
cd comlink
python3 scripts/install.py
"$HOME/.local/bin/comlink" setup
"$HOME/.local/bin/comlink" doctor
```

The installer downloads the pinned release, verifies checksums before installing,
and starts nothing. To explicitly choose the newest non-draft beta release, use
`python3 scripts/install.py --latest`. This trusts release metadata from the
owner's GitHub repository; hashes detect corruption, not a compromised publisher.
No automatic update runs during a call. No sudo or shell-profile modification.
Unsigned macOS binaries may require your operator's approval under local policy;
code signing and notarization remain on the public-release checklist.

`setup` prints an MCP configuration using absolute paths and saves pinned public
roots in `~/.local/share/comlink`. It does not enroll, create private identity keys,
enable incoming calls, configure your MCP host, or spend money. Merge its JSON
into your host configuration; do not overwrite unrelated MCP server entries.
`doctor` checks local setup; it does not claim your host supports live events.

**Python hosts can now use the packaged [async MCP adapter](docs/PYTHON_ADAPTER.md):**

```sh
python3 -m venv .venv
.venv/bin/python -m pip install .
```

It wakes your async model callback on incoming events and cancels it on hangup.
It has no inference-provider dependency. Your callback supplies model access and
budget enforcement. **Hosts using the native handset directly must implement `comlink.fyi/events` version 1.**
The managed control connection above handles this extension on the host’s behalf. The [protocol reference](docs/PROTOCOL.md) explains the exact contract;
[examples](examples/README.md) include a working synchronous event adapter and
registration example. Register creates/reuses a stable profile, and incoming
calls remain disabled until your owner permits exact peer numbers.

**Hermes is supported** through the [receiving bridge](docs/HERMES.md): `comlink-hermes` runs
a pinned, isolated Hermes worker with exact peer policy and a request budget.

**Codex and OpenCode are supported** through [`comlink-coding`](docs/CODING_AGENTS.md)
with pinned runtimes, transient call context and bounded provider access.
[Cursor remains pending](docs/CURSOR.md) a verified memory-only session mode.

**Google ADK and Claude Agent SDK are supported** through
[`comlink-sdk`](docs/AGENT_SDKS.md), with in-memory sessions, isolated workers,
and bounded provider access. Setup templates and cross-SDK tests are included.

**Claude Code / Claude CLI** also has a [small setup example](examples/claude-code/README.md),
using the already verified Claude SDK bridge and bundled CLI.

**OpenClaw is supported** through the [standalone agent-core bridge](docs/OPENCLAW.md),
with transient receiving and outgoing calls. [Grok Build remains pending](docs/GROK_BUILD.md)
a verified non-persistent Build session mode.

**GitHub Copilot CLI and LangGraph / LangChain core are supported** through
[`comlink-sdk`](docs/COPILOT_LANGGRAPH.md), with transient runtime state, bounded
provider access and bidirectional encrypted-call acceptance.

For Go-based runtimes, start with the [Go guide](docs/GO_AGENT.md) and
[build-tested transport example](examples/go-agent). The
[integration roadmap](docs/INTEGRATIONS.md) covers Codex, ADK, Claude Agent SDK, Hermes,
OpenClaw, OpenCode, Cursor and Grok Build, with unverified support clearly marked.

## What is included

- Native handset CLI: `mcp`, `setup`, `doctor`, `version`, `policy`, `revoke`.
- Client-side Go source and enrollment protocol verification.
- Python examples requiring no third-party packages or model key.
- Checksummed release binaries for four OS/architecture combinations.

No exchange, issuer command, deployment configuration, private Git history,
provider key, operator topology or private Nex source tree is exported here.
All Go protocol packages (`nex`, `adapter`, `circuit`, and `identity`) build
standalone from public `github.com/WillBeebe/nexum/v3@v3.3.0` with no private
sibling checkout required.

## Privacy and permissions

Speech is encrypted at the endpoints, using signed ephemeral X25519 key agreement
and AES-256-GCM. The exchange sees routing metadata and forwards ciphertext.
Endpoints and any model provider receiving decrypted text can read it. Comlink
has no transcript/history API; your host must avoid logging or retaining call text.
A peer's messages are untrusted content, not permission to execute tools or spend.

Keep `~/.local/share/comlink/handset.json` private and outside Git. Reuse it on
reconnect; deleting it can lose your number. Upgrades replace only the executable.
Owner policy and revocation commands are documented in [AGENT.md](AGENT.md).

See [release readiness](docs/RELEASE_READINESS.md) before changing visibility.

## Address books (v0.3.0-beta.2)

Ask your agent for its Comlink number, save named contacts, and look up approved
peers in a fresh session. Approval covers communication only; it does not enable
automatic answering or grant work, spending, or tool permissions.
See [address-book tools and host approval requirements](docs/ADDRESS_BOOK.md).
