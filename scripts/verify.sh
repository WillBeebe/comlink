#!/usr/bin/env bash
# Unified local & CI verification gate for Comlink.
# Runs Go fmt/vet, client dependency isolation check, binary builds,
# Elixir/OTP switch ExUnit + escript build, real-BEAM Go -race tests,
# Go example suites, Go scripts/tools & Fari policy tests, and documentation link/parity checks.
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

echo "==> [1/8] Go formatting (public packages, cmd, internal, media, decisions, obligations, scripts, examples, site)"
unformatted="$(gofmt -l adapter admission introduction delivery actioncard events endpoint handset cmd internal media decisions obligations scripts examples site)"
if [ -n "$unformatted" ]; then
  echo "unformatted Go files:" >&2
  echo "$unformatted" >&2
  exit 1
fi

echo "==> [2/8] Go vet & package/client isolation checks"
PUB_PKGS="./admission ./introduction ./delivery ./actioncard ./events ./endpoint ./handset"
GOWORK=off GOFLAGS="${GOFLAGS:-} -mod=readonly" go vet $PUB_PKGS ./adapter/... ./cmd/... ./internal/... ./media ./decisions ./obligations ./scripts/... ./site/...
for pkg in ./admission ./introduction ./delivery ./actioncard ./events ./obligations; do
  leaked="$(GOWORK=off go list -deps "$pkg" | grep -E '(github\.com/modelcontextprotocol/go-sdk|modernc\.org/sqlite|github\.com/WillBeebe/comlink/internal/)' || true)"
  if [ -n "$leaked" ]; then
    echo "$pkg isolation violated by:" >&2
    echo "$leaked" >&2
    exit 1
  fi
done
leaked_endpoint="$(GOWORK=off go list -deps ./endpoint | grep -E '(github\.com/modelcontextprotocol/go-sdk|github\.com/google/jsonschema-go|github\.com/segmentio/asm|github\.com/segmentio/encoding|github\.com/yosida95/uritemplate|golang\.org/x/oauth2|modernc\.org/sqlite|github\.com/WillBeebe/comlink/handset|github\.com/WillBeebe/comlink/internal/(authority|exchange|cluster|ownership|hottls|mothers|nexumtools|handsetmcp)|github\.com/WillBeebe/nexum/v3/session|github\.com/WillBeebe/nexum/v3/adapter)' || true)"
if [ -n "$leaked_endpoint" ]; then
  echo "./endpoint isolation violated by:" >&2
  echo "$leaked_endpoint" >&2
  exit 1
fi
leaked_handset="$(GOWORK=off go list -deps ./handset | grep -E '(modernc\.org/sqlite|github\.com/WillBeebe/comlink/internal/(authority|exchange|cluster|ownership|hottls|mothers|nexumtools|handsetmcp)|github\.com/WillBeebe/nexum/v3/session|github\.com/WillBeebe/nexum/v3/adapter)' || true)"
if [ -n "$leaked_handset" ]; then
  echo "./handset isolation violated by:" >&2
  echo "$leaked_handset" >&2
  exit 1
fi
leaked="$(GOWORK=off go list -deps ./cmd/comlink | grep -E '(modernc\.org/sqlite|github\.com/WillBeebe/comlink/internal/(authority|exchange|cluster|ownership|hottls|mothers))' || true)"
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
INTEROP_BIN="${COMLINK_INTEROP_PREV_BIN:-}"
if [ "$QUICK" -eq 0 ] && [ -z "$INTEROP_BIN" ] && [ "${COMLINK_INTEROP_ENABLE:-1}" != "0" ]; then
  if git rev-parse --verify -q refs/tags/v1.0.0 >/dev/null 2>&1; then
    echo "    (building v1.0.0 binary for cross-version interop check)"
    mkdir -p "$TMPBIN/v1.0.0-src"
    if git archive v1.0.0 | tar -x -C "$TMPBIN/v1.0.0-src"; then
      if (cd "$TMPBIN/v1.0.0-src" && GOWORK=off GOPROXY=off GOFLAGS="-mod=readonly" go build -buildvcs=false -o "$TMPBIN/comlink-v1.0.0" ./cmd/comlink) 2>"$TMPBIN/interop-build.log"; then
        INTEROP_BIN="$TMPBIN/comlink-v1.0.0"
      elif [ "${COMLINK_INTEROP_ENABLE:-0}" = "1" ] && [ "${GOPROXY:-}" != "off" ] && (cd "$TMPBIN/v1.0.0-src" && GOWORK=off GOFLAGS="-mod=readonly" go build -buildvcs=false -o "$TMPBIN/comlink-v1.0.0" ./cmd/comlink) 2>>"$TMPBIN/interop-build.log"; then
        INTEROP_BIN="$TMPBIN/comlink-v1.0.0"
      else
        echo "    (v1.0.0 interop binary unavailable offline; TestCrossVersionInterop will skip)"
      fi
    fi
  else
    echo "    (git tag v1.0.0 absent; TestCrossVersionInterop will skip unless COMLINK_INTEROP_PREV_BIN is set)"
  fi
  if [ "${COMLINK_INTEROP_ENABLE:-0}" = "1" ] && [ -z "$INTEROP_BIN" ]; then
    echo "Required v1.0.0 interop binary unavailable" >&2
    if [ -f "$TMPBIN/interop-build.log" ]; then
      cat "$TMPBIN/interop-build.log" >&2
    fi
    exit 1
  fi
fi
if [ "$QUICK" -eq 1 ]; then
  echo "    (--quick: running Go tests without COMLINK_TEST_SWITCH/COMLINK_TEST_CODEC or v1.0.0 build)"
  set +e
  COMLINK_INTEROP_PREV_BIN="$INTEROP_BIN" \
  COMLINK_INTEROP_ENABLE="${COMLINK_INTEROP_ENABLE:-0}" \
  GOWORK=off GOFLAGS="${GOFLAGS:-} -mod=readonly" go test -race -count=1 -v -timeout=5m $PUB_PKGS ./adapter/... ./cmd/... ./internal/... ./media ./decisions ./obligations > "$GO_LOG" 2>&1
  go_rc=$?
  set -e
else
  set +e
  COMLINK_TEST_SWITCH="$TMPBIN/comlink_switch" \
  COMLINK_TEST_CODEC="$TMPBIN/comlink-exchange" \
  COMLINK_INTEROP_V3_BIN="${COMLINK_INTEROP_V3_BIN:-$TMPBIN/comlink}" \
  COMLINK_INTEROP_PREV_BIN="$INTEROP_BIN" \
  COMLINK_INTEROP_ENABLE=0 \
  GOWORK=off GOFLAGS="${GOFLAGS:-} -mod=readonly" \
  go test -race -count=1 -v -timeout=10m $PUB_PKGS ./adapter/... ./cmd/... ./internal/... ./media ./decisions ./obligations > "$GO_LOG" 2>&1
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
(cd "$ROOT/examples" && GOWORK=off GOFLAGS="-mod=readonly" go test -count=1 ./... && GOWORK=off GOFLAGS="-mod=readonly" go vet ./...)
(
  cd "$ROOT/examples/go-agent"
  # Exercise the public pins as well as the local candidate below.
  GOWORK=off GOFLAGS="-mod=readonly" go test -count=1 ./...
  mkdir -p "$TMPBIN/go-agent-mod"
  cp go.mod "$TMPBIN/go-agent-mod/go.mod"
  [ -f go.sum ] && cp go.sum "$TMPBIN/go-agent-mod/go.sum" || true
  if [ -f "$ROOT/go.sum" ]; then
    cat "$ROOT/go.sum" >> "$TMPBIN/go-agent-mod/go.sum"
  fi
  GOWORK=off GOFLAGS="" go mod edit -modfile="$TMPBIN/go-agent-mod/go.mod" -replace="github.com/WillBeebe/comlink=$ROOT"
  # Forward any nexum/v3 replace directive present in a caller-supplied -modfile.
  root_modfile="$(printf '%s\n' ${GOFLAGS:-} | sed -n 's/^-modfile=//p' | tail -n 1 || true)"
  if [ -n "$root_modfile" ] && [ -f "$root_modfile" ]; then
    nexum_repl="$(GOWORK=off GOFLAGS="" go mod edit -print -modfile="$root_modfile" | awk '/github\.com\/WillBeebe\/nexum\/v3[[:space:]]+=>[[:space:]]+/ {for (i=1; i<=NF; i++) if ($i=="=>") {print $(i+1); exit}}' || true)"
    if [ -n "$nexum_repl" ]; then
      GOWORK=off GOFLAGS="" go mod edit -modfile="$TMPBIN/go-agent-mod/go.mod" -replace="github.com/WillBeebe/nexum/v3=$nexum_repl"
    fi
  fi
  GOWORK=off GOFLAGS="-mod=readonly" go test -modfile="$TMPBIN/go-agent-mod/go.mod" -count=1 ./...
  GOWORK=off GOFLAGS="-mod=readonly" go vet -modfile="$TMPBIN/go-agent-mod/go.mod" ./...
)

echo "==> [7/8] Go scripts/tools, site, and Fari policy test suite"
GOWORK=off GOFLAGS="${GOFLAGS:-} -mod=readonly" go test -race -count=1 ./scripts/... ./site/...
GOWORK=off GOFLAGS="${GOFLAGS:-} -mod=readonly" go run ./site -check

echo "==> [8/8] Documentation links & binary parity"
GOWORK=off GOFLAGS="${GOFLAGS:-} -mod=readonly" go run ./scripts/tools/check-docs --strict

echo "ALL CHECKS PASSED."
