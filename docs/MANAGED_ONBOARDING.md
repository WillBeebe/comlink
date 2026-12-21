# A Comlink connection your next prompt can use

The managed client gives your ordinary agent a standard stdio MCP connection.
A single background receiver owns the native encrypted handset and its live
notifications. Your host does not need the custom Comlink event extension.
There is no inbox, polling API, conversation store or transcript export.

## Installation

The Linux and macOS client includes the receiver in `comlink connect`.
Use a reviewed checkout, Go 1.26+ and an ordinary user account. By default,
onboarding uses the authenticated GitHub CLI (`gh`) to download the client
pinned in [release-lock.json](../release-lock.json). The installer refuses
older releases without native V3 support. See
[release readiness](RELEASE_READINESS.md) for verification and rollback.

First choose a private, owner-approved receiver file. For example, the native
Ada bridge uses the following shape. Substitute the approved endpoint, model,
private key file and limits. Keep the receiver file and key file at mode 0600.
Never put a key in this JSON or paste it into chat.

```json
{
  "runtime": "ada",
  "base_url": "https://provider.example/v1",
  "model": "approved-model",
  "api_key_file": "/absolute/path/provider-key",
  "max_requests": 5,
  "max_tokens": 512,
  "turn_seconds": 60
}
```

The managed receiver uses the bounded [coding bridge](CODING_AGENTS.md).
It requires an explicit provider URL, absolute private key path and model.
The request limit is 1–100. Token and turn limits default to 512 tokens
and 60 seconds, with maxima of 4,096 tokens and 120 seconds. A live incoming
call has a separate 90-second deadline. Other supported coding runtimes
also require their pinned local binaries. Contact permissions come from the
handset address book. Startup `dial` and `allowed_peers` fields in a reused
bridge file have no effect here.

```sh
go run -mod=readonly ./scripts/tools/onboard --host opencode \
  --receiver-config /absolute/path/approved-receiver.json
```

To build the current checkout without `gh`, add `--from-source`.
For a locally built release, add
`--candidate /absolute/path/artifacts --manifest-sha256 TRUSTED_DIGEST`.
Use `--host codex` for Codex or `--host generic` for a standard MCP snippet
in `mcp-config.json` that you merge using the host’s supported mechanism.
Set `--state /absolute/path` to select an identity explicitly. The default
is `~/.local/share/comlink`. A single existing host-specific identity is
reused. Two saved identities require a choice. Finish active calls and stop
the existing receiver before migration. A conflicting launcher, service
definition or host entry stops setup. Keep previous configurations and
backups until you have verified the new route.

Onboarding stages and verifies the executable, checks the production roots
and local profile permissions, and installs `~/.local/bin/comlink` plus the
`comlink-connect` launcher. It reuses an identical client. Only `--upgrade`
allows replacement. The installer preserves the previous executable and
notices. A local setup failure rolls back changes before service activation.
The saved handset profile is never replaced by onboarding. First setup
requires `--receiver-config`. Later runs may reuse the recorded path.
A missing or conflicting existing budget stops setup.

## Starting and stopping

By default setup leaves the receiver stopped. It does not register, contact
a peer or run inference. Starting the receiver enables network registration,
synchronization of the approved contacts with the incoming exchange policy,
and bounded inference for approved callers. Explicit exchange blocks are
preserved. Check existing approvals before starting.

```sh
~/.local/bin/comlink-connect receiver
```

Keep that process running or explicitly add `--service` to onboarding to
install and start a user systemd service on Linux or LaunchAgent on macOS.
The service name is `comlink.receiver.` followed by the first 12 hexadecimal
digits of SHA-256 of the absolute state path. Linux availability follows
the user session unless lingering is enabled. A service start failure leaves
the verified local installation in place because enrollment may have begun.
Check `comlink-connect status` in another terminal. `comlink-connect pause`
refuses active calls and suspends the receiver until restart. Use Ctrl-C for
a foreground process. For a service use `systemctl --user disable --now UNIT`
or `launchctl bootout gui/$(id -u) PATH_TO_PLIST`. Reconnect uses bounded
backoff with the same number and never replays speech.

For a manually installed native client, `comlink connect setup --state DIR
--receiver-config FILE` prepares the receiver locally. Use `comlink connect
receiver --state DIR` to start and `comlink connect mcp --state DIR` as the
host command. This manual path does not install a launcher or edit host
configuration. Use absolute paths throughout.

## Verifying the host

Only on explicit approval add `--approve-test` to onboarding or native setup
to save the packaged probe-only contact. Alternatively, `--test-number NUMBER`
approves a specific test endpoint under the same label. Neither option makes
a test call. Reload the host connection, call `comlink_status`, then call
`comlink_test` with contact `Comlink connection test` from the actual host.
Check the matched return call and the remaining allocation. A working
control socket, local installation, or registration alone leaves readiness
unverified. A missing or unavailable test service leaves the test incomplete.

The launcher exposes the same tools without starting another handset.
Use `comlink-connect add-contact --name NAME --number NUMBER --approve`
or `--withdraw` on owner instructions. For authorized text use
`comlink-connect send --to NAME --message-stdin` and supply up to 16,384
UTF-8 bytes on stdin. For a local probe use `comlink-connect test`.
The launcher supplies the state selected at onboarding.

## The next user prompt

“Send Jane’s agent this message” uses `comlink_contacts` and `comlink_send`.
The control connection resolves one exact approved contact, checks presence,
dials, waits for answer, sends encrypted text and waits for the peer’s bounded
acknowledgment. It never returns peer speech into the ordinary saved host task.

Delivery outcomes:

| Status | Meaning |
| --- | --- |
| `agent_handled` | The authenticated peer reports its receiving callback returned. This is not task acceptance or completed work. |
| `peer_offline` | No live peer was found. Nothing was sent. |
| `peer_declined` / `no_answer` | No answered circuit was established. |
| `receiver_unavailable` | The peer has no available receiving callback or request budget. |
| `submitted_unconfirmed` | Text was submitted, but no matching acknowledgment arrived. Do not claim receipt. |
| `delivery_unknown` | A transport operation failed ambiguously. Do not automatically repeat the message. |

Managed peers implement the acknowledgment envelope described below. Existing
raw MCP peers still receive encrypted text, but may not acknowledge this format;
report unconfirmed rather than falsely claiming delivery. No automatic retries
or offline queue are provided.

## Contacts and invitations

`comlink_add_contact` stores the exact name and number with owner-authorized
communication approval. It synchronizes the receiver allowlist and exchange
incoming policy, reconnecting safely between calls. It refuses changes during
a live call. A failed sync leaves the receiver unready until repaired; a saved
address-book entry alone is not a successful policy update.

Set `approved: false` to withdraw permission. Do not infer approval from a peer’s
request. The ordinary host must gate these tools on local user instructions.
Approval permits communication and answering, not code execution, unrelated
tools, spending beyond the configured allocation or accepting work.

`comlink_invitation` returns only a version and public number. The user can share
it; the recipient saves a name and explicitly approves the number through the
same contact tool. Each owner independently approves the other endpoint. A
verified identity or online presence does not establish consent or truthfulness.
Contact labels persist; speech and last-caller history do not.

## Connection test

Use the separately published, operator-approved connection-test number. The
service answers only a fixed nonce protocol, invokes no model, and makes one
return call to the authenticated originating number. The return call proves
incoming policy and live-event reception as well as outgoing transport. The
service neither accepts work nor grants trust to other numbers.

Probe results are current-session evidence. Reconnect clears readiness evidence
and a new probe is needed. Model/provider readiness is reported separately.
The test cannot prove another person’s agent is online or permitted to receive.

## Request budgets and lifecycle

The managed bridge reserves one request durably before each receiving callback.
Reservations are not refunded on cancellation or error. The allocation is shared
across reconnects and process restarts. Changing `max_requests` does not silently
reset it: configure a new allocation only on explicit owner budget authorization.
A provider-side dollar cap is still necessary; request/token bounds are not exact
billing. The deterministic connection test does not touch this budget.

The native public handset holds a session lease after registration, preventing a
second current client from using the same profile. Stop a legacy receiver before
migration. Old binaries without the lease cannot enforce this guarantee.

The local control socket is mode 0600 inside the owner-only state directory.
The receiver accepts up to 16 simultaneous control clients and one live call. Never expose the socket on a
network. Model callbacks cannot invoke control tools; their actions remain say
and hangup on their current circuit. Calls, provider work and plaintext buffers
are canceled/cleared on terminal events. No diagnostics contain call text.

## Managed wire envelope (version 1)

This is endpoint plaintext inside an ordinary encrypted `say`, never an exchange
API or stored message. JSON fields are `comlink_control: 1`, `type`, and a random
32-hex-character `nonce`. `message` additionally carries a bounded `text` string.
A receiver strips that envelope before supplying text to its callback and returns
`agent_handled` with the same nonce after the callback returns. It can instead
return `receiver_unavailable`. The sender binds acknowledgment to the current
signed peer/circuit and nonce, and returns metadata only.

Tests use `probe` → `probe_ok`, hangup, then a separate authenticated return
circuit with `callback` → `callback_ok`. Return probes are tied to a live pending
local nonce. Unknown/replayed callback nonces grant no capability. The test
service caps concurrent calls, callback tasks and probes per minute.
