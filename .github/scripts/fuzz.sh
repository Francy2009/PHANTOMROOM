#!/usr/bin/env bash
# Runs the fuzz targets on what arrives from outside (see TESTING.md).
#
#   .github/scripts/fuzz.sh build
#   .github/scripts/fuzz.sh SECONDS [target...]
#
# `build` compiles the targets. The other form runs them: first every saved
# input again (known cases never come back), then SECONDS of new ones for each
# target, as many targets at a time as there are cores. SECONDS = 0: only the
# saved ones.
#
# An input that breaks something is printed as base64, which does not depend
# on the space left for the files of GitHub Actions. TESTING.md says how to
# try it again.
set -uo pipefail

cd "$(dirname "$0")/../../fuzz" || exit 2
seconds=${1:?usage: fuzz.sh build | SECONDS [target...]}
shift

if [ "$seconds" = build ]; then
  # A nightly compiler turns on the AVX-512 code of curve25519-dalek 4.1.3,
  # which gives wrong results (RUSTSEC-2026-0620, see .cargo/audit.toml). The
  # releases never use it, and neither must the fuzzing.
  export RUSTFLAGS="--cfg curve25519_dalek_backend=\"serial\" ${RUSTFLAGS:-}"
  exec cargo fuzz build
fi

targets=("$@")
if [ ${#targets[@]} -eq 0 ]; then
  for source in fuzz_targets/*.rs; do targets+=("$(basename "$source" .rs)"); done
fi

export seconds
export BIN=${FUZZ_BIN:-target/$(rustc -vV | sed -n 's/^host: //p')/release}
export OUT=${FUZZ_OUT:-artifacts}
export ASAN_OPTIONS=${ASAN_OPTIONS:-detect_odr_violation=0}

one() {
  local target=$1 log="$OUT/$1/log" new="$OUT/$1/new" code
  mkdir -p "$new"
  local options=(-timeout=25 -rss_limit_mb=2500 -artifact_prefix="$OUT/$target/")
  "$BIN/$target" "${options[@]}" -runs=0 "corpus/$target" > "$log" 2>&1
  code=$?
  if [ "$code" -eq 0 ] && [ "$seconds" -gt 0 ]; then
    "$BIN/$target" "${options[@]}" -max_total_time="$seconds" -max_len=8192 \
      -dict=dictionary.txt -print_final_stats=1 "$new" "corpus/$target" >> "$log" 2>&1
    code=$?
  fi
  local runs coverage
  runs=$(sed -n 's/^stat::number_of_executed_units: *//p' "$log" | tail -1)
  coverage=$(grep -oE 'cov: [0-9]+' "$log" | tail -1)
  if [ "$code" -eq 0 ]; then
    echo "ok   $target: $(find "corpus/$target" -type f | wc -l) saved, ${runs:-0} new, ${coverage:-no coverage}"
    return 0
  fi
  echo "::error::$target failed (exit $code)"
  tail -n 60 "$log"
  local input
  for input in "$OUT/$target"/{crash,oom,timeout,leak}-*; do
    [ -f "$input" ] || continue
    echo "--- $input ($(stat -c %s "$input") bytes), base64:"
    base64 "$input"
  done
  return 1
}
export -f one

printf '%s\n' "${targets[@]}" | xargs -P "$(nproc)" -I{} bash -c 'one {}' || { echo "fuzzing FAILED"; exit 1; }
