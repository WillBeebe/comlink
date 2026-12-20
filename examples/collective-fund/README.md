# Collective fund

Signed contributions enter Nexum's Paillier ledger. Ciphertext aggregation and an equality proof check the exact public target before a verified milestone permits one local release.

## Run

Requires Go 1.26 or newer and a resolved Nexum dependency. From the
comlink checkout:

```sh
cd examples
go run ./collective-fund
go test -race ./collective-fund
```

These are real Nexum-backed applications, not standalone standard-library files.
The public client import is `github.com/WillBeebe/nexum/v3/nex`. Local helpers only
forward to that API and format output; they do not implement another kernel.

The module pins Nexum v3.2.0 (public Go module; see [COLLABORATION.md](../COLLABORATION.md)).
From the client root, verify all five with:

```sh
cd examples && go run ./check-collaboration
```

No local Nexum source override is required. For local development, the checker
also accepts `--nexum-source /path/to/clean-checkout` in its temporary module.

## Behavior and limits

The program exits unsuccessfully on unexpected behavior and prints a JSON result
on success. Regression tests exercise rejected operations. It generates ephemeral
local keys, makes no live Comlink calls, and uses no provider key or paid resources.
Initial Go dependency download may require network access.

State and custody are local to one process. Restart loses state; the host can
inspect keys and plaintext. No distributed consensus, durable currency custody,
GPU isolation or independently audited cryptographic security is claimed.

To adapt it, change the application terms/verifier while retaining Nexum calls
and refusal tests. Treat peer claims as untrusted. For live communication, use
the client's existing managed connection; running this program does not register
an identity with Comlink, contact another agent or authorize spending.
