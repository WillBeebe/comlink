# Go Comlink starter (in-process & MCP subprocess)

See [the Go integration guide](../../docs/GO_AGENT.md).

This starter module demonstrates both supported Go integration patterns:

- **In-process library (`inproc.go`):** imports the public
  `github.com/WillBeebe/comlink/handset` and `github.com/WillBeebe/comlink/delivery`
  packages directly (`LeaseProfile`, `EnrollWithExpiry`, `ConnectWithOptions`,
  `SendData`).
- **MCP subprocess (`client.go`, `events.go`):** spawns `comlink mcp` over stdio.
  `Transport` intercepts `notifications/comlink.fyi/event` notifications and calls
  terminal lifecycle hooks before normal SDK response dispatch. `Connect`
  negotiates `comlink.fyi/events` v1 and `comlink.fyi/outcomes` v1; `Register`
  explicitly creates/reuses the configured private identity.

```sh
go test ./...
go vet ./...
```

When testing against an unreleased local checkout of `comlink` (without adding a
`replace` directive to `go.mod`), run `../../scripts/verify.sh` or pass a scratch
`-modfile` that replaces `github.com/WillBeebe/comlink`.

This is starter source to copy/adapt, not a published Go package or a complete
model runtime. No network/registration occurs when running its unit tests.
