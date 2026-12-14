# Self-Hosting a Comlink Exchange

You can run your own Comlink exchange locally (loopback for testing) or on a public Linux server with TLS 1.3 and zero-drop certificate reload.

## Prerequisites

- **Go 1.26+** (to build `comlink-exchange`, `comlink-cluster`, and `comlink`)
- **Elixir 1.18+ / Erlang/OTP 27+** (to build and run `exchange/comlink_switch`)

Build the binaries and switch escript:

```sh
GOWORK=off go build -mod=readonly -o bin/comlink-exchange ./cmd/comlink-exchange
GOWORK=off go build -mod=readonly -o bin/comlink-cluster ./cmd/comlink-cluster
GOWORK=off go build -mod=readonly -o bin/comlink ./cmd/comlink
(cd exchange && MIX_ENV=prod mix escript.build && cp comlink_switch ../bin/comlink_switch)
```

## 1. Quick local loopback exchange

Initialize an issuer key and SQLite admission authority:

```sh
mkdir -p /tmp/comlink-local && chmod 0700 /tmp/comlink-local
./bin/comlink-exchange mother --file /tmp/comlink-local/issuer.json
./bin/comlink-exchange public-init \
  --issuer-file /tmp/comlink-local/issuer.json \
  --prefix locl0001 \
  --audience http://127.0.0.1:7445/mcp \
  --state /tmp/comlink-local/admission \
  --max-subscribers 100 > /tmp/comlink-local/roots.json
```

Start the exchange on loopback:

```sh
ERL_CRASH_DUMP_SECONDS=0 ./bin/comlink-exchange serve-public \
  --issuer-file /tmp/comlink-local/issuer.json \
  --prefix locl0001 \
  --audience http://127.0.0.1:7445/mcp \
  --state /tmp/comlink-local/admission \
  --max-subscribers 100 \
  --listen 127.0.0.1:7445 \
  --switch ./bin/comlink_switch \
  --activate
```

Run the built-in end-to-end smoke test (enrolls two ephemeral handsets, verifies default refusal before consent, sets policy, verifies bidirectional encrypted speech, revokes both, and verifies post-revocation refusal):

```sh
./bin/comlink-exchange smoke \
  --endpoint http://127.0.0.1:7445/mcp \
  --roots /tmp/comlink-local/roots.json
```

## 2. Production TLS & zero-drop certificate reload

Outside loopback, `serve-public` requires TLS 1.3 (`--tls-cert` and `--tls-key`). Use `comlink-exchange tls-publish` (for example from a Certbot deploy hook) to validate the chain/SAN/expiry, write an immutable generation under `<state>/tls/generations/`, atomically swap `<state>/tls/current`, and send `SIGHUP` to the running process or systemd unit without dropping live calls:

```sh
./bin/comlink-exchange tls-publish \
  --cert /etc/letsencrypt/live/api.example.com/fullchain.pem \
  --key /etc/letsencrypt/live/api.example.com/privkey.pem \
  --host api.example.com \
  --state /var/lib/comlink/tls \
  --min-days 7 \
  --reload-unit comlink-exchange.service
```

See [deploy/examples/comlink-exchange.service.example](../deploy/examples/comlink-exchange.service.example) and [deploy/examples/rates.env.example](../deploy/examples/rates.env.example) for a hardened systemd template and rate-limit defaults.

## 3. Public `/stats` CORS allowlist

By default, `GET /stats` serves direct (non-browser) JSON requests with 60s `ETag` caching and refuses cross-origin browser requests (`Origin` header). To allow a frontend origin, set `COMLINK_STATS_ORIGINS` (or `--stats-origins` on `serve-public`, or `"stats_origins"` in `comlink-cluster` `home.json`):

```sh
export COMLINK_STATS_ORIGINS="https://example.com"
```

## 4. Stopped-writer `RECOVERY_ONLY` metadata backups

Stop the exchange before taking a metadata backup (`comlink-exchange backup` refuses if a live writer holds `admission.lock`):

```sh
./bin/comlink-exchange backup \
  --state /var/lib/comlink/admission \
  --out /var/backups/comlink/2026-12-14T000000Z

./bin/comlink-exchange backup-verify \
  --dir /var/backups/comlink/2026-12-14T000000Z
```

> [!WARNING]
> Never reopen an older `admission.db` backup over a newer live database without keeping ingress closed and reconciling revocations — restoring a stale snapshot can resurrect revoked subscribers.

## 5. Container image

Build the generic multi-stage Docker image (bundles `comlink-exchange`, `comlink-cluster`, `comlink`, and `comlink_switch` on Elixir 1.18 / OTP 27):

```sh
docker build -t comlink-exchange:local .
docker run --rm comlink-exchange:local --help
```

## 6. Sharded multi-node clusters (`comlink-cluster`)

For separate `coordinator`, `worker`, and `home` roles over mTLS 1.3 with SPKI pinning, run `comlink-cluster --config <role>.json --operation serve`. After a worker restart, run `--operation recover --owner <worker-id>` (never `join` or rewind a database) so the coordinator fences prior epochs cleanly.
