#!/usr/bin/env bash
# phantom-mem is the only crate with `unsafe` code: its tests again, under two
# tools that see what a passing test does not (see TESTING.md).
#
#   .github/scripts/memory.sh asan        needs a nightly toolchain
#   .github/scripts/memory.sh valgrind    needs valgrind
#
# Do not run it as root: root may lock any amount of memory, and a test that
# needs the lock to be refused fails.
set -euo pipefail

cd "$(dirname "$0")/../.."

# Path of the test program that cargo has just built.
test_program() {
  cargo test --locked -p phantom-mem --lib --no-run --message-format=json "$@" \
    | python3 -c 'import json, sys
for line in sys.stdin:
    message = json.loads(line)
    if message.get("executable") and message["target"]["name"] == "phantom_mem":
        print(message["executable"])'
}

case ${1:-} in
  asan)
    # Memory that `memfd_secret` gives is used here for real.
    # - Leaks: valgrind looks for them. Here the search needs a system call
    #   that the cage of one of the tests forbids.
    # - The skipped test: AddressSanitizer replaces `mlock` with a function
    #   that always succeeds, so a refusal cannot be tried.
    program=$(RUSTFLAGS="-Zsanitizer=address" test_program \
      --target "$(rustc -vV | sed -n 's/^host: //p')" --target-dir target/asan)
    ASAN_OPTIONS=detect_leaks=0 "$program" \
      --skip secret_vec_falls_back_to_guarded_heap_when_mlock_denied
    ;;
  valgrind)
    # Valgrind does not know `memfd_secret`: the guarded memory is used
    # instead, so between the two runs both kinds are covered. The cage and
    # hardening tests put limits on the whole process and are left out.
    program=$(test_program)
    valgrind --quiet --error-exitcode=9 --leak-check=full \
      --errors-for-leak-kinds=definite "$program" --test-threads=1 \
      secret_alloc ram_vault ram_dir
    ;;
  *) sed -n '2,11p' "$0"; exit 2 ;;
esac
