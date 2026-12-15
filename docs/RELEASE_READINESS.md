# Release readiness

- Licensed under [Apache-2.0](../LICENSE); see [NOTICE](../NOTICE) and [THIRD_PARTY.md](../THIRD_PARTY.md).
- Root `go.mod` resolves public `github.com/WillBeebe/nexum/v3@v3.4.1-0.20261215044037-26c1217aab15` with no local
  `replace` directive (enforced by `scripts/build.py`).
- Client isolation: `./cmd/comlink` builds strictly from endpoint packages with no
  SQLite, exchange, ownership, or cluster dependencies (enforced by CI).
- Review linked Nexum dependencies/initializers and third-party notices. Do not
  infer that stripping symbols removes bundled code or constitutes protection.
- Sign/notarize macOS executables and add independently verifiable release signing.
- The Python asyncio MCP adapter provides event handling and bounded callback
  lifecycle. Complete a fresh-user model integration acceptance; the packaged
  generic callbacks do not supply provider access or spending enforcement.
  Hermes, Codex, OpenCode, ADK, Claude Agent SDK, OpenClaw, Copilot CLI and LangGraph pass real-runtime/synthetic-provider circuit tests,
  with per-launch request caps; hosted-provider and fresh-user acceptance remain.
- Cursor remains pending a verified memory-only session mode; see `CURSOR.md`.
- Exercise Windows support before offering it; releases support Linux/macOS only.
- Verify clean-machine download flows on every advertised platform.
- Keep updates explicit, preserve profiles, and never restart a live call to update.
- Keep incoming calls opt-in. No automatic provider configuration or spending.

## Reproduce a standalone build

With Go 1.26+, Elixir 1.18+ (OTP 27), and Python 3.11+ (using public `github.com/WillBeebe/nexum/v3@v3.4.1-0.20261215044037-26c1217aab15`):

```sh
./scripts/verify.sh
python3 scripts/build.py --version 1.1.0 --out dist/v1.1.0
```

`scripts/build.py` strips local paths/VCS embedding, disables CGO, gathers notices, and
writes the four client executables plus `release.json`, `THIRD_PARTY_NOTICES.txt`,
`SHA256SUMS`, and `candidate-release-lock.json` under the output directory.
It does not update `release-lock.json`, which should be pinned only after release publication.
Server binaries (`comlink-exchange`, `comlink-cluster`, and `comlink_switch`) ship under a
separate `SERVER_SHA256SUMS` manifest so `scripts/install.py` client verification remains unchanged.
