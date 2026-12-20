#!/usr/bin/env bash
# Runs every ProVerif model and compares each RESULT line with the
# expected outcome.  Exits non-zero on any difference.
set -euo pipefail
cd "$(dirname "$0")"

expect() {
    local model=$1
    shift
    local output
    output=$(proverif -lib phantomroom "$model.pv" | grep '^RESULT' || true)
    local actual
    actual=$(printf '%s\n' "$output" | sed -E 's/.* is (true|false)\.$/\1/' | tr '\n' ' ' | sed 's/ $//')
    if [[ "$actual" == "$*" ]]; then
        echo "ok    $model: $actual"
    else
        echo "FAIL  $model: expected [$*] got [$actual]"
        printf '%s\n' "$output"
        return 1
    fi
}

status=0
# secrecy x2, injective agreement, agreement, reachability x2
expect handshake true true true true false false || status=1
# both key exchanges broken + code leaked: must be readable
expect handshake_sanity false false || status=1
# the handshake gives no offline guessing oracle
expect guessing true || status=1
# the public slot tag does (design limit, covered by code entropy)
expect guessing_slot_tag false || status=1
exit $status
