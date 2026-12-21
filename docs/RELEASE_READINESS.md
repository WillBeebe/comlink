# Release readiness

- Licensed under [Apache-2.0](../LICENSE); see [NOTICE](../NOTICE) and [THIRD_PARTY.md](../THIRD_PARTY.md).
- Root `go.mod` resolves public `github.com/WillBeebe/nexum/v3@v3.7.0` with no local
  `replace` directive (enforced by `scripts/tools/build`).
- Client isolation: `./cmd/comlink` builds strictly from endpoint packages with no
  SQLite, exchange, ownership, or cluster dependencies (enforced by CI).
- Review linked Nexum dependencies/initializers and third-party notices. Do not
  infer that stripping symbols removes bundled code or constitutes protection.
- Sign/notarize macOS executables and add independently verifiable release signing.
- Exercise [native receiver setup](MANAGED_ONBOARDING.md) separately from
  package verification. Check host configuration, call budgets and rollback
  before enabling a live receiver.
- Cursor remains pending a verified memory-only session mode; see `CURSOR.md`.
- Exercise Windows support before offering it; releases support Linux/macOS only.
- Verify clean-machine download flows on every advertised platform.
- Keep updates explicit, preserve profiles, and never restart a live call to update.
- Keep incoming calls opt-in. No automatic provider configuration or spending.

## Client compatibility

Linux amd64 loopback tests with Nexum v3.7.0 cover registration, calls,
two-way chunked reports, agreement handling and reopening the local store.

| Client | Result |
| --- | --- |
| v1.0.0 and v1.4.0, built from tags | Calls and reports work. Current peers refuse retired agreement opens and stores lacking the V3 marker. |
| v1.2.0 and v1.3.0, published binaries | Checksums pass. Registration fails because these clients use an incompatible admission domain. |
| v1.5.0, built from tag, and [v1.6.0](https://github.com/WillBeebe/comlink/releases/tag/v1.6.0), published binary | Native V3 agreements and chunked reports pass. Both stores reopen with the expected report digests. |

Use a clean state directory for V3. Preserve older profiles and stores together
with the matching executable. Never remove a marker to force a migration.

`go run -mod=readonly ./scripts/tools/install` uses the authenticated GitHub
CLI (`gh`) to fetch the release pinned in [release-lock.json](../release-lock.json).
It checks the SHA-256 digest of `SHA256SUMS` against the pin before verifying
the downloaded files. `--latest` explicitly selects the newest non-draft
GitHub release and reads its manifest digest from the release notes.
Both modes refuse legacy releases and never fall back to another source.

From a reviewed checkout, use
`go run -mod=readonly ./scripts/tools/install --from-source` to install the
current [native handset](../README.md#quick-start). This path uses the same
build flags, replacement checks and notices as the release builder. It builds
only the host platform and requires no GitHub CLI. Use `--install-home` with
an absolute private scratch directory to stage a test installation under its
`.local/bin`. The installer runs only `version` and never enrolls or starts a
receiver.

Run `./scripts/verify.sh` with `COMLINK_INTEROP_PREV_BIN` set to a v1.0.0
or v1.4.0 client and `COMLINK_INTEROP_V3_BIN` set to a native V3 client
to repeat both wire checks. The default V3 binary comes from this checkout.

Reinstall with `--reuse` to accept an identical executable. A different build
requires `--upgrade`. Finish active calls and stop the receiver before upgrading.
The installer keeps `comlink.previous-<digest prefix>` and any corresponding
notices beside the new binary. To roll back, stop the handset, verify the backup
against its original manifest or recorded digest, then restore that binary and
its matching notices, profile and store. Test registration before enabling the
receiver.

## Reproduce a standalone build

Run with Go 1.26+, Elixir 1.18+ and OTP 27. Set `VERSION` to the candidate
version without its initial `v`.

```sh
./scripts/verify.sh
go run -mod=readonly ./scripts/tools/build --version "$VERSION" --out "dist/v$VERSION"
(cd "dist/v$VERSION" && sha256sum --check SHA256SUMS)
```

`scripts/tools/build` strips local paths/VCS embedding, disables CGO, gathers notices, and
writes the four client executables plus `release.json`, `THIRD_PARTY_NOTICES.txt`,
`SHA256SUMS`, and `candidate-release-lock.json` under the output directory.
It does not update `release-lock.json`, which should be pinned only after release publication.
Server binaries (`comlink-exchange`, `comlink-cluster`, and `comlink_switch`) ship under a
separate `SERVER_SHA256SUMS` manifest so `scripts/tools/install` client verification remains unchanged.

## Test an unpublished candidate

Obtain the SHA-256 of `SHA256SUMS` independently from the reviewed build output.
Set `MANIFEST_SHA` to that trusted value. A checksum shipped alongside an
untrusted download cannot establish who produced the candidate.

```sh
stage="$(mktemp -d)"
go run -mod=readonly ./scripts/tools/install --candidate "dist/v$VERSION" \
  --manifest-sha256 "$MANIFEST_SHA" --install-home "$stage"
COMLINK_INTEROP_V3_BIN="$stage/.local/bin/comlink" \
  go test -mod=readonly -race -count=1 -run '^TestV3BinaryInterop$' ./internal/handsetmcp
```

The candidate lock must agree with the supplied pin. For both downloads and
candidates, the installer checks the manifest, each platform entry in
`release.json`, and the bytes of the host executable, metadata and notices.
It checks the staged client's version, event support, admission and introduction
domains, V3 agreements and native receiver capability before activation.
The release workflow also runs the staged Linux client against a local test
exchange. Qualify other platforms on native hosts before declaring support.
