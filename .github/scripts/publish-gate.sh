#!/usr/bin/env bash
# crates.io publish gate.
#
# Two independent checks:
#
# 1. Manifest check (hard, offline): every internal `phantom-*` path dependency
#    must also declare a `version` equal to the one of that crate, which is the
#    workspace version unless its manifest says another. Internal deps are
#    declared once in the root `[workspace.dependencies]` table and inherited by
#    members via `.workspace = true`, but a member may also inline one, so both
#    places are checked. Without the version `cargo publish` fails with "no
#    matching package named `phantom-*`".
# 2. Dry-run check: `cargo publish --dry-run` per crate in topological order.
#    Dependent crates cannot resolve their internal deps until those deps are
#    actually on crates.io, so that specific error is reported as SKIP. Any
#    other error is a real failure.
#
# Usage: .github/scripts/publish-gate.sh
set -uo pipefail

# Topological order: dependents must come after their dependencies.
CRATES=(
  phantom-mem
  phantom-crypto
  phantom-text
  phantom-tripwire
  phantom-wasm-cdr
  phantom-net
  phantom-app
)

root_manifest=Cargo.toml
version=$(sed -n '/^\[workspace.package\]/,/^\[/p' "$root_manifest" \
  | grep -m1 '^version = ' | cut -d'"' -f2)
if [ -z "$version" ]; then
  echo "::error::cannot read [workspace.package] version from $root_manifest"
  exit 1
fi
echo "workspace version: $version"

# --- 1. manifest check -------------------------------------------------------
manifest_failed=0

# A `phantom-* = { path = ..., version = "..." }` line must carry the current
# version of that crate. Prints an error and flags the failure when it does not.
check_line() {
  local file=$1 line=$2
  local dep wanted
  dep=$(printf '%s' "$line" | cut -d' ' -f1)
  wanted=$(grep -m1 '^version = ' "crates/$dep/Cargo.toml" | cut -d'"' -f2)
  wanted=${wanted:-$version}
  if ! printf '%s' "$line" | grep -qF "version = \"$wanted\""; then
    echo "::error file=$file::$dep must declare version = \"$wanted\""
    manifest_failed=1
  fi
}

# Root table: [workspace.dependencies].
while IFS= read -r line; do
  [ -z "$line" ] && continue
  check_line "$root_manifest" "$line"
done < <(grep -E '^phantom-[a-z-]+ = \{ path = ' "$root_manifest")

# Published members only: any inlined `phantom-*` path dependency. Guest
# crates under `wasm-guests/` are `publish = false` and are not checked.
while IFS= read -r manifest; do
  [ -z "$manifest" ] && continue
  while IFS= read -r line; do
    [ -z "$line" ] && continue
    check_line "$manifest" "$line"
  done < <(grep -E '^phantom-[a-z-]+ = \{ path = ' "$manifest")
done < <(find crates -name Cargo.toml -print \
  | xargs grep -lE '^phantom-[a-z-]+ = \{ path = ' 2>/dev/null)

if [ "$manifest_failed" -ne 0 ]; then
  echo "manifest gate FAILED"
  exit 1
fi
echo "manifest gate OK"

# --- 2. dry-run check --------------------------------------------------------
status=0
for crate in "${CRATES[@]}"; do
  echo "--- dry-run $crate ---"
  log=$(mktemp)
  if cargo publish --locked -p "$crate" --dry-run 2>&1 | tee "$log"; then
    echo "OK   $crate"
  elif grep -qE 'no matching package named `phantom-[a-z-]+` found' "$log"; then
    # Expected on a first release: the internal dep is not on crates.io yet.
    echo "SKIP $crate (internal dependency not published yet)"
  else
    echo "::error::dry-run failed for $crate"
    status=1
  fi
  rm -f "$log"
done

if [ "$status" -ne 0 ]; then
  echo "publish gate FAILED"
  exit 1
fi
echo "publish gate OK"
