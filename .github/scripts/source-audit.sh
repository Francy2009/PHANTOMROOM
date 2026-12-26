#!/usr/bin/env bash
# Rules about the source that no compiler checks. Shared by the CI and by the
# release workflow, so that both apply the same ones.
#
# Usage: .github/scripts/source-audit.sh        (from the repository root)
set -uo pipefail
# The last command of a pipeline runs in this shell and not in a copy of it,
# where what `rule` writes in `status` would be lost.
shopt -s lastpipe

status=0
# rule NAME: fails when something is left on standard input.
rule() {
  local name=$1 found
  found=$(cat)
  if [ -n "$found" ]; then
    printf '%s\n' "$found"
    echo "::error::$name"
    status=1
  else
    echo "ok   $name"
  fi
}

# A rule that cannot fail proves nothing: try one first.
echo "broken" | rule "a broken rule" > /dev/null
[ "$status" -eq 1 ] || { echo "::error::a broken rule would go unnoticed"; exit 1; }
status=0

grep -nE '^name = "(wgpu|wry|tauri|webkit2gtk|cranelift|wasmtime)"' \
  Cargo.lock wasm-guests/cdr-guest/Cargo.lock \
  | rule "no GPU, WebView or JIT dependency"

# Actual `unsafe` code outside phantom-mem is a failure. Matches `unsafe {`,
# `unsafe fn/impl/trait/extern/mod/static`, `unsafe(...)`, `#[unsafe(...)]` and
# legacy `#[no_mangle]`. Allowlisted: wasm-guests/cdr-guest-abi is an audited
# no_std macro shim whose `#[no_mangle]` export contains no `unsafe` block (see
# its module docs); the crate itself forbids unsafe_code.
grep -RIn --include='*.rs' -E '\bunsafe[[:space:]]*(\{|\(|\[|fn|impl|trait|extern|mod|static|opaque|auto)|#\[unsafe\(|#\[no_mangle\]' \
  crates wasm-guests \
  | grep -v '^crates/phantom-mem/' \
  | grep -v '^wasm-guests/cdr-guest-abi/' \
  | rule "unsafe code only in phantom-mem"

# Runtime disk writes are forbidden. Allowlisted:
# - crates/phantom-wasm-cdr/build.rs copies the compiled guest into OUT_DIR at
#   build time only (never at runtime);
# - crates/phantom-net/src/tor_engine.rs creates 0700 directories only under
#   RAM-backed /dev/shm for Arti state/cache (fails closed when /dev/shm is
#   absent);
# - crates/phantom-mem makes the folders in /dev/shm;
# - crates/*/tests/ are programs of their own, which are never released.
grep -RInE 'File::(create|options)|OpenOptions|DirBuilder|temp_dir|symlink|fs::(write|copy|rename|create_dir|hard_link|soft_link|set_permissions)' \
  --include='*.rs' --exclude='*_tests.rs' crates wasm-guests \
  | grep -v '^crates/phantom-mem/' \
  | grep -v '^crates/phantom-wasm-cdr/build.rs' \
  | grep -v '^crates/phantom-net/src/tor_engine.rs' \
  | grep -v '^crates/[^/]*/tests/' \
  | rule "no disk writes in application code"

# An action referenced by tag can be changed under us by whoever owns it. What
# begins with `./` is in this repository, at the same commit.
grep -nE '^[[:space:]]*(- )?uses:' .github/workflows/*.yml \
  | grep -vE 'uses: ([A-Za-z0-9_-][A-Za-z0-9_./-]*@[0-9a-f]{40}|\./[A-Za-z0-9_./-]+)([[:space:]]|$)' \
  | rule "every action is pinned to a full commit"

# The fuzzing must look at the decoders that are released.
version_in() { awk -v name="\"$2\"" '$1 == "name" { found = $3 == name } $1 == "version" && found { print $3 }' "$1"; }
for crate in fdeflate image-webp png zune-core zune-jpeg \
  hayro-cmap hayro-font hayro-interpret hayro-syntax kurbo quick-xml read-fonts skrifa; do
  released=$(version_in wasm-guests/cdr-guest/Cargo.lock "$crate")
  fuzzed=$(version_in fuzz/Cargo.lock "$crate")
  if [ -z "$released" ] || ! grep -qxF -- "$released" <<< "$fuzzed"; then
    echo "$crate: released $released, fuzzed $fuzzed"
  fi
done | rule "the fuzzed decoders are the released ones"

# The network of the tests must never be reachable from what users run.
grep -nE '^default[[:space:]]*=.*test-network' crates/*/Cargo.toml \
  | rule "the test network is never a default feature"

# The README shows the version: a badge left behind would name an older tag.
python3 scripts/badges.py --check 2>&1 \
  | rule "the badges of the README are up to date"

exit "$status"
