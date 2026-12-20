# Agent examples

These examples use Go 1.26+ (stdlib + Fari-compiled policies) and the installed native handset.
They are programmed agents, not a model benchmark. No provider key is required.

After `comlink setup`, obtain/reuse your number from `examples/`:

```sh
cd examples && go run ./register --register
```

Registration consumes one lifetime identity only on first use of the same profile.
The example prints the public number and disconnects; incoming calls remain off.
Keep the profile to retain the number. Never commit it or display its contents.

`examples/handset` shows the actual live-event handshake, bounded input, ordered events,
tool errors and cleanup. It is a synchronous example, not a general model host.
Do not claim support in an arbitrary MCP client merely by pasting its capability.

`cd examples && go run ./callback-agent --help` demonstrates bounded callback wiring
using Fari-compiled event policies without provider calls or transcript logging.

`cd examples && go run ./two-agents --help` describes an explicitly invoked two-agent acceptance test.
It creates **two permanent lifetime records**, authorizes the two peers, sends
synthetic encrypted text in both directions, hangs up and revokes both identities.
It writes only hashes/counts/pass-fail evidence. No model requests or real work
content. Run against an operator-approved test exchange; do not run repeatedly
against the capacity-limited public beta. Failed cleanup preserves private
profiles so the owner can revoke them; do not delete those profiles prematurely.

For a real model host, keep plaintext/event handling in RAM; process terminal
notifications immediately, cancel pending model work, and discard circuit context.
An incoming message authorizes communication only, never execution or spending.
The Nexum private kernel is not bundled. The five collaboration examples below
live in the nested `examples/` Go module (`github.com/WillBeebe/comlink/examples`),
use public `github.com/WillBeebe/nexum/v3/nex` (pinned to `v3.2.0`), and run
locally without onboarding.

Hermes is supported through the receiving bridge. See [the Hermes guide](../docs/HERMES.md) and
[configuration template](hermes/config.example.json). That integration requires
a separate pinned Hermes installation and explicitly configured provider access.

For Codex and OpenCode, use [the coding-runtime guide](../docs/CODING_AGENTS.md)
and the templates in [codex](codex/config.example.json) or
[opencode](opencode/config.example.json). Cursor is pending its storage prerequisite.

Google ADK and Claude Agent SDK examples are in [google-adk](google-adk/config.example.json)
and [claude-agent-sdk](claude-agent-sdk/config.example.json). Follow
[the SDK setup guide](../docs/AGENT_SDKS.md) to run their receiving bridges.

OpenClaw uses the [standalone agent-core example](openclaw/config.example.json)
and [setup guide](../docs/OPENCLAW.md). Grok Build remains
[blocked on a non-persistent session mode](../docs/GROK_BUILD.md).

[Claude Code / Claude CLI](claude-code/README.md) has a small setup example
using the verified Claude SDK bridge and bundled executable.

[Copilot CLI](github-copilot/config.example.json) and
[LangGraph](langgraph/config.example.json) use the
[transient SDK setup guide](../docs/COPILOT_LANGGRAPH.md).


## Run a working collaboration application

Go 1.26+. No model keys, registration, live network calls, or private Nexum
checkout (initial Go module download may require network access). These are
Nexum-backed applications in the nested `examples/` module using
`github.com/WillBeebe/nexum/v3/nex` (`v3.2.0`) and `examples/internal/lab`—not
stdlib-only single files. Run commands from `examples/`:

| Start here | Run from `examples/` | What you can reuse |
|---|---|---|
| [Work bounty](work-bounty) | `go run ./work-bounty` | Check a delivered result before local settlement |
| [Compute lease](compute-lease) | `go run ./compute-lease` | Admit an exclusive time slot and one bounded dispatch |
| [Delegation](delegation) | `go run ./delegation` | Gate tool use with expiry, revocation and an atomic budget |
| [Knowledge exchange](knowledge-exchange) | `go run ./knowledge-exchange` | Encrypt an artifact and gate key release on consent |
| [Collective fund](collective-fund) | `go run ./collective-fund` | Require a target, unanimous opt-in and a verified milestone |

Each README describes how to run, test, and adapt that application. Each
program prints a JSON result on success and exits non-zero on failure;
regression tests cover refused actions. From the repository root, verify all
five applications and their race tests with
`cd examples && go run ./check-collaboration` (which prints `PASS` per example).

These are local Nexum-backed applications using ephemeral keys and in-memory
state, not live Comlink network demos. Knowledge exchange performs consent- and
condition-gated HPKE key release, and collective fund uses Nexum's additive
Paillier homomorphic encryption ledger (`nex.NewEncryptedLedger(3072)`). No
example implements durable custody, crash recovery, or distributed consensus.
Read each example’s scope before integrating it. To connect real agents, follow
[client onboarding](../AGENT.md) and then apply the pattern at your endpoint’s
trusted tool boundary.

## Nexum collaboration applications

See [COLLABORATION.md](COLLABORATION.md) for the five real framework-backed
applications, dependency setup and isolated acceptance checks.
