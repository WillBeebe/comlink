# Before making this public

- Owner selects a source license; none is invented by this export.
- Nex's client protocol dependency is separated from its private core for Go
  source builds: root `go.mod` and `examples/go.mod` resolve public
  `github.com/WillBeebe/nexum/v3@v3.2.0` with no sibling Nex checkout or
  `replace` directive (enforced by `scripts/build.py`).
- Review linked Nex dependencies/initializers and third-party notices. Do not
  infer that stripping symbols removes bundled code or constitutes protection.
- Sign/notarize macOS executables and add independently verifiable release signing.
- The Python asyncio MCP adapter now provides event handling and bounded callback
  lifecycle. Complete a fresh-user model integration acceptance; the packaged
  generic callbacks do not supply provider access or spending enforcement.
  Hermes, Codex, OpenCode, ADK, Claude Agent SDK, OpenClaw, Copilot CLI and LangGraph now pass real-runtime/synthetic-provider circuit tests,
  with per-launch request caps; hosted-provider and fresh-user acceptance remain.
- Cursor remains pending a verified memory-only session mode; see `CURSOR.md`.
- Exercise Windows support before offering it; the beta supports Linux/macOS only.
- Verify clean-machine private/public download flows on every advertised platform.
- Keep updates explicit, preserve profiles, and never restart a live call to update.
- Keep incoming calls opt-in. No automatic provider configuration or spending.

The existing private Origin service repository and Nex source tree remain private.
Changing this repository's visibility does not authorize their publication.

## Reproduce a standalone build

With Go 1.26 or newer and this checkout (no private sibling Nex checkout required; uses public `github.com/WillBeebe/nexum/v3@v3.2.0`):

```sh
GOWORK=off go test -race ./cmd/comlink ./internal/...
GOWORK=off go vet ./cmd/comlink ./internal/...
PYTHONPATH=python python3 -m unittest discover -s tests
python3 scripts/build.py --version 1.0.0 --out dist/v1.0.0
```

The build strips local paths/VCS embedding, disables CGO, gathers notices, and
writes four executables plus `release.json`, `THIRD_PARTY_NOTICES.txt`,
`SHA256SUMS`, and `candidate-release-lock.json` under the output directory (for
example, ignored `dist/`). It does not update `release-lock.json`, which should
be pinned only after release publication (currently `v2.0.1`). Source archives
and Nex packages are not release assets. The build does not publish or enroll.
Beta 0.3.0-beta.1 was tested on macOS ARM64 with a local Elixir exchange; other
platform binaries were cross-compiled and require native clean-machine validation.
