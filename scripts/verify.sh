#!/usr/bin/env bash
# Unified local & CI verification gate for Comlink.
# Runs Go fmt/vet, client dependency isolation check, binary builds,
# Elixir/OTP switch ExUnit + escript build, real-BEAM Go -race tests,
# Python adapter tests, Go example tests, and documentation link/parity checks.
#
# Usage:
#   scripts/verify.sh          # full suite (including real-BEAM Go tests)
#   scripts/verify.sh --quick  # fast inner-loop (skips real-BEAM Go acceptance)
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

QUICK=0
for arg in "$@"; do
  case "$arg" in
    --quick) QUICK=1 ;;
    -h|--help)
      sed -n '2,9p' "$0"
      exit 0
      ;;
    *)
      echo "unknown argument: $arg" >&2
      exit 2
      ;;
  esac
done

TMPBIN="$(mktemp -d "${TMPDIR:-/tmp}/comlink-verify.XXXXXX")"
SWITCH_BAK=""
cleanup() {
  if [ -n "$SWITCH_BAK" ] && [ -f "$SWITCH_BAK" ]; then
    mv -f "$SWITCH_BAK" "$ROOT/exchange/comlink_switch"
  elif [ -z "$SWITCH_BAK" ]; then
    rm -f "$ROOT/exchange/comlink_switch"
  fi
  rm -rf "$TMPBIN"
}
trap cleanup EXIT

if [ -f "$ROOT/exchange/comlink_switch" ]; then
  SWITCH_BAK="$TMPBIN/comlink_switch.orig"
  cp -p "$ROOT/exchange/comlink_switch" "$SWITCH_BAK"
fi

echo "==> [1/8] Go formatting (cmd, internal, media, decisions)"
unformatted="$(gofmt -l cmd internal media decisions)"
if [ -n "$unformatted" ]; then
  echo "unformatted Go files:" >&2
  echo "$unformatted" >&2
  exit 1
fi

echo "==> [2/8] Go vet & client isolation check"
GOWORK=off GOFLAGS="${GOFLAGS:-} -mod=readonly" go vet ./cmd/... ./internal/... ./media ./decisions
leaked="$(GOWORK=off go list -deps ./cmd/comlink | grep -E '(modernc\.org/sqlite|/internal/(authority|exchange|cluster|ownership|hottls|mothers))' || true)"
if [ -n "$leaked" ]; then
  echo "cmd/comlink client isolation violated by:" >&2
  echo "$leaked" >&2
  exit 1
fi

echo "==> [3/8] Go binary builds (all cmd/* entrypoints)"
for bin in comlink comlink-exchange comlink-cluster comlink-bank comlink-shard-soak; do
  GOWORK=off GOFLAGS="${GOFLAGS:-} -mod=readonly" go build -o "$TMPBIN/$bin" "./cmd/$bin"
done

echo "==> [4/8] Elixir/OTP switch ExUnit suite + escript build"
(
  cd "$ROOT/exchange"
  COMLINK_TEST_CODEC="$TMPBIN/comlink-exchange" mix test --trace
  mix escript.build
)
cp "$ROOT/exchange/comlink_switch" "$TMPBIN/comlink_switch"

echo "==> [5/8] Go tests (-race, surfacing skips)"
GO_LOG="$TMPBIN/go-test.log"
if [ "$QUICK" -eq 1 ]; then
  echo "    (--quick: running Go tests without COMLINK_TEST_SWITCH/COMLINK_TEST_CODEC)"
  set +e
  GOWORK=off GOFLAGS="${GOFLAGS:-} -mod=readonly" go test -race -count=1 -v -timeout=5m ./cmd/... ./internal/... ./media ./decisions > "$GO_LOG" 2>&1
  go_rc=$?
  set -e
else
  set +e
  COMLINK_TEST_SWITCH="$TMPBIN/comlink_switch" \
  COMLINK_TEST_CODEC="$TMPBIN/comlink-exchange" \
  GOWORK=off GOFLAGS="${GOFLAGS:-} -mod=readonly" \
  go test -race -count=1 -v -timeout=10m ./cmd/... ./internal/... ./media ./decisions > "$GO_LOG" 2>&1
  go_rc=$?
  set -e
fi
grep -E '^(ok|\?|FAIL)' "$GO_LOG" || true
skips="$(grep -E -- '--- SKIP:' "$GO_LOG" || true)"
if [ -n "$skips" ]; then
  echo "    Skipped Go tests:"
  echo "$skips" | sed 's/^/      /'
fi
if [ "$go_rc" -ne 0 ]; then
  echo "Go test failure details:" >&2
  grep -B2 -A25 -E -- '--- FAIL:|FAIL\t' "$GO_LOG" >&2 || tail -n 80 "$GO_LOG" >&2
  exit "$go_rc"
fi

echo "==> [6/8] Go example suites"
(cd "$ROOT/examples" && GOWORK=off go test -count=1 ./...)
(cd "$ROOT/examples/go-agent" && GOWORK=off go test -count=1 ./...)

echo "==> [7/8] Python adapter test suite"
PYTHONPATH="$ROOT/python" python3 -m unittest discover -s "$ROOT/tests"

echo "==> [8/8] Documentation links & binary parity"
python3 "$ROOT/scripts/check-docs.py" --strict

echo "ALL CHECKS PASSED."
