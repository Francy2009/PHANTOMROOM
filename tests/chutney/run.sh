#!/usr/bin/env bash
# End-to-end PhantomRoom test over a private Tor network built by Chutney.
#
#   CHUTNEY_PATH=/path/to/chutney tests/chutney/run.sh
#
# Needs: tor + tor-gencert (0.4.8 or newer), python3, a Chutney checkout.
# Builds phantomroom with the test-only `test-network` feature, starts the
# network (3 authorities, 5 relays, 3 onion services for the mailboxes),
# starts three phantom-mailboxd daemons behind those onions and runs one
# tor-host / tor-join session through it.  Everything is torn down on exit.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
: "${CHUTNEY_PATH:?set CHUTNEY_PATH to a Chutney checkout}"
export CHUTNEY_PATH
export PHANTOMROOM_CHUTNEY_TEMPLATES="$here"
# Chutney waits this long for every node to bootstrap.
export CHUTNEY_START_TIME="${CHUTNEY_START_TIME:-180}"

network="$here/phantomroom.net"
chutney="$CHUTNEY_PATH/chutney"
pids=()

cleanup() {
    for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
    "$chutney" stop "$network" >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "== building"
(cd "$repo" && cargo build --locked -p phantom-app --features test-network \
    && cargo build --locked -p phantom-mailboxd)
binary="$repo/target/debug/phantomroom"
mailboxd="$repo/target/debug/phantom-mailboxd"

echo "== configuring and starting the Tor test network"
"$chutney" configure "$network"
"$chutney" start "$network"
"$chutney" wait_for_bootstrap "$network"

nodes="$CHUTNEY_PATH/net/nodes"
mailboxes=()
port=7101
for dir in "$nodes"/*m; do
    hostname_file="$dir/hidden_service/hostname"
    for _ in $(seq 1 60); do [[ -s "$hostname_file" ]] && break; sleep 1; done
    onion=$(tr -d '[:space:]' < "$hostname_file")
    PHANTOM_MAILBOX_LISTEN="127.0.0.1:$port" \
        PHANTOM_MAILBOX_POW_ENDPOINT="$onion:443" \
        "$mailboxd" &
    pids+=("$!")
    mailboxes+=("$onion:443")
    port=$((port + 1))
done
if [[ ${#mailboxes[@]} -ne 3 ]]; then
    echo "expected 3 mailbox onion services, found ${#mailboxes[@]}" >&2
    exit 1
fi
echo "mailboxes: ${mailboxes[*]}"

echo "== running a tor-host / tor-join session"
PHANTOMROOM_TEST_TOR_NETWORK="$nodes/arti.toml" \
    python3 "$here/session.py" "$binary" "${mailboxes[@]}"
