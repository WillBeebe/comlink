#!/usr/bin/env bash
# Verify that a candidate compiler preserves Comlink's generated policies and actors.
set -euo pipefail
cd "$(dirname "$0")/.."
compiler="${FARIC:-faric}"
out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT
for src in adapter/{gatepolicy/gate_policy,outcomepolicy/outcome_policy}.fari \
           internal/relayhealth/policy.fari {scripts,examples}/policy/policy.fari; do
  dir="$(dirname "$src")"
  case "$dir" in
    scripts/policy|examples/policy) target="${src%.fari}_fari.go" ;;
    *) target="${src%.fari}_gen.go" ;;
  esac
  mkdir -p "$out/$dir"
  "$compiler" go -package "$(basename "$dir")" -o "$out/$target" "$src"
  cmp "$target" "$out/$target"
done
for src in exchange/test/fari/*.fari; do
  target="${src%.fari}.erl"
  "$compiler" erlang -o "$out/$(basename "$target")" "$src"
  cmp "$target" "$out/$(basename "$target")"
done
echo "Comlink Fari 4 policies and Fari 1 actors match."
