#!/usr/bin/env bash
# phantom-mem is the only crate with `unsafe` code: its tests again, under two
# tools that see what a passing test does not (see TESTING.md).
#
#   .github/scripts/memory.sh asan        needs a nightly toolchain
#   .github/scripts/memory.sh valgrind    needs valgrind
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
    # - The first two skipped tests: AddressSanitizer replaces `mlock` and
    #   `mlockall` with functions that do nothing and always succeed.
    # - The last one wipes all the memory of the program, and that includes the
    #   huge map that AddressSanitizer keeps of it.
    program=$(RUSTFLAGS="-Zsanitizer=address" test_program \
      --target "$(rustc -vV | sed -n 's/^host: //p')" --target-dir target/asan)
    ASAN_OPTIONS=detect_leaks=0 "$program" \
      --skip secret_vec_falls_back_to_guarded_heap_when_mlock_denied \
      --skip everything_is_locked_unless_a_limit_counts \
      --skip nothing_stays_in_ram_after_the_end
    ;;
  valgrind)
    # Valgrind does not know `memfd_secret`: the guarded memory is used
    # instead, so between the two runs both kinds are covered. The cage and
    # hardening tests put limits on the whole process and are left out.
    program=$(test_program)
    valgrind --quiet --error-exitcode=9 --leak-check=full \
      --errors-for-leak-kinds=definite "$program" --test-threads=1 \
      secret_alloc ram_vault ram_dir wiping_alloc swap
    ;;
  *) sed -n '2,6p' "$0"; exit 2 ;;
esac
