#!/usr/bin/env bash
# Private Tor network on 127.0.0.1, for the end-to-end tests that need real
# Tor circuits and onion services (3 directory authorities + 12 relays), and
# an obfs4 bridge to enter it.
#
#   scripts/tor-testnet.sh start  DIR   build and start the network, wait for it
#   scripts/tor-testnet.sh stop   DIR   stop only the processes started from DIR
#   scripts/tor-testnet.sh status DIR   show the relays in the consensus
#
# DIR/network.txt is what `ArtiTorProvider::new_on_test_network` reads, and
# DIR/bridge.txt is a file for `--ponti`.
# Needs `tor`, `tor-gencert` and `obfs4proxy` (Debian/Ubuntu packages `tor` and
# `obfs4proxy`). Nothing here touches the public Tor network.
set -euo pipefail

AUTHORITIES=3
RELAYS=${TESTNET_RELAYS:-12}
# Seconds between the first votes; must divide 30 minutes.
FIRST_VOTES=40
OR_BASE=${TESTNET_OR_BASE:-27000}
DIR_BASE=${TESTNET_DIR_BASE:-28000}
BRIDGE_PORT=${TESTNET_BRIDGE_PORT:-29000}

usage() { sed -n '2,13p' "$0"; exit 2; }
[ $# -eq 2 ] || usage
action=$1
mkdir -p "$2"
root=$(cd "$2" && pwd)

node_dir() { printf '%s/node%02d' "$root" "$1"; }

common_config() { # index
  cat <<CONF
TestingTorNetwork 1
DataDirectory $(node_dir "$1")
Nickname test$(printf '%02d' "$1")
Address 127.0.0.1
ORPort 127.0.0.1:$((OR_BASE + $1)) IPv4Only
SocksPort 0
ContactInfo testnet
RunAsDaemon 1
PidFile $(node_dir "$1")/pid
Log notice file $(node_dir "$1")/notice.log
ShutdownWaitLength 0
AssumeReachable 1
ExitRelay 1
ExitPolicy accept *:80
ExitPolicyRejectPrivate 0
EnforceDistinctSubnets 0
CONF
}

start() {
  for program in tor tor-gencert obfs4proxy; do
    command -v "$program" > /dev/null || { echo "missing: $program" >&2; exit 1; }
  done
  [ ! -e "$root/authorities" ] || { echo "already built: $root" >&2; exit 1; }
  : > "$root/authorities"
  : > "$root/network.txt"
  for ((i = 0; i < AUTHORITIES; i++)); do
    dir=$(node_dir "$i")
    mkdir -p -m 700 "$dir" "$dir/keys"
    echo testnet | tor-gencert --create-identity-key -m 12 \
      -a "127.0.0.1:$((DIR_BASE + i))" --passphrase-fd 0 \
      -i "$dir/keys/authority_identity_key" \
      -s "$dir/keys/authority_signing_key" \
      -c "$dir/keys/authority_certificate" 2>/dev/null
    v3ident=$(awk '/^fingerprint / { print $2 }' "$dir/keys/authority_certificate")
    common_config "$i" > "$dir/torrc"
    : > "$dir/torrc.auth"
    printf 'DirAuthority test%02d orport=%d no-v2 v3ident=%s 127.0.0.1:%d %040d\n' \
      "$i" "$((OR_BASE + i))" "$v3ident" "$((DIR_BASE + i))" 0 > "$dir/torrc.auth"
    fingerprints=$(tor --list-fingerprint --quiet -f "$dir/torrc" --DirAuthority \
      "$(sed 's/^DirAuthority //' "$dir/torrc.auth")" | awk '{ $1=""; gsub(/ /,""); print }' | tail -1)
    ed=$(tor --list-fingerprint ed25519 --quiet -f "$dir/torrc" --DirAuthority \
      "$(sed 's/^DirAuthority //' "$dir/torrc.auth")" 2>/dev/null | awk '{ print $2 }' | tail -1)
    printf 'DirAuthority test%02d orport=%d no-v2 v3ident=%s 127.0.0.1:%d %s\n' \
      "$i" "$((OR_BASE + i))" "$v3ident" "$((DIR_BASE + i))" "$fingerprints" >> "$root/authorities"
    printf 'authority test%02d %s\n' "$i" "$v3ident" >> "$root/network.txt"
    printf 'fallback %s %s 127.0.0.1:%d\n' "$fingerprints" "$ed" "$((OR_BASE + i))" >> "$root/network.txt"
  done
  # Votes happen on multiples of FIRST_VOTES: start right after one, so that
  # every relay has introduced itself before the next. A consensus that misses
  # some is only replaced ten minutes later.
  sleep $((FIRST_VOTES - $(date +%s) % FIRST_VOTES))
  for ((i = 0; i < AUTHORITIES + RELAYS; i++)); do
    dir=$(node_dir "$i")
    if ((i >= AUTHORITIES)); then
      mkdir -p -m 700 "$dir"
      common_config "$i" > "$dir/torrc"
    fi
    cat "$root/authorities" >> "$dir/torrc"
    if ((i < AUTHORITIES)); then
      cat >> "$dir/torrc" <<CONF
DirPort 127.0.0.1:$((DIR_BASE + i)) IPv4Only
AuthoritativeDirectory 1
V3AuthoritativeDirectory 1
TestingV3AuthInitialVotingInterval $FIRST_VOTES
TestingV3AuthInitialVoteDelay 4
TestingV3AuthInitialDistDelay 4
V3AuthVotingInterval 10 minutes
V3AuthVoteDelay 20
V3AuthDistDelay 20
AuthDirMaxServersPerAddr 0
TestingDirAuthVoteExit *
TestingDirAuthVoteGuard *
TestingDirAuthVoteHSDir *
TestingMinExitFlagThreshold 0
MinUptimeHidServDirectoryV2 0
CONF
    fi
    tor -f "$dir/torrc" --quiet
  done
  printf 'waiting for a consensus with every relay'
  for ((t = 0; t < 180; t++)); do
    if [ "$(consensus_relays)" -ge $((AUTHORITIES + RELAYS)) ]; then
      echo; status; start_bridge; return
    fi
    printf .; sleep 1
  done
  echo; echo "timeout: $(consensus_relays) relays in the consensus" >&2; exit 1
}

# One more relay, that only the file for `--ponti` names.
start_bridge() {
  local dir line; dir=$(node_dir $((AUTHORITIES + RELAYS)))
  mkdir -p -m 700 "$dir"
  { common_config $((AUTHORITIES + RELAYS)) | grep -v '^Exit'
    cat "$root/authorities"
    cat <<CONF
BridgeRelay 1
PublishServerDescriptor 0
ExtORPort auto
ServerTransportPlugin obfs4 exec $(command -v obfs4proxy)
ServerTransportListenAddr obfs4 127.0.0.1:$BRIDGE_PORT
CONF
  } > "$dir/torrc"
  tor -f "$dir/torrc" --quiet
  for ((t = 0; t < 60; t++)); do
    # The transport writes the line with its key, not where it is and whose.
    line=$(grep '^Bridge ' "$dir/pt_state/obfs4_bridgeline.txt" 2>/dev/null || true)
    if [ -n "$line" ] && [ -s "$dir/fingerprint" ]; then
      line=${line/<IP ADDRESS>:<PORT>/127.0.0.1:$BRIDGE_PORT}
      line=${line/<FINGERPRINT>/$(awk '{ print $2 }' "$dir/fingerprint")}
      echo "$line" > "$root/bridge.txt"
      echo "bridge ready"; return
    fi
    sleep 1
  done
  echo "timeout: no bridge" >&2; exit 1
}

consensus_relays() {
  local file; file=$(node_dir 0)/cached-microdesc-consensus
  [ -f "$file" ] || { echo 0; return; }
  # Relays that are Running, Valid, guards and hidden-service directories.
  grep '^s ' "$file" | grep Running | grep Guard | grep -c HSDir || true
}

status() { echo "relays usable as guard and HSDir: $(consensus_relays)"; }

stop() {
  for pidfile in "$root"/node*/pid; do
    [ -f "$pidfile" ] || continue
    pid=$(cat "$pidfile")
    # Only a tor process that runs from this directory: after a restart of the
    # machine the number may be nobody's, or belong to another program.
    [ -r "/proc/$pid/cmdline" ] || continue
    if { tr '\0' ' ' < "/proc/$pid/cmdline"; } 2>/dev/null | grep -qF -- "$root/"; then
      kill "$pid"
    fi
  done
}

case $action in
  start) start ;;
  stop) stop ;;
  status) status ;;
  *) usage ;;
esac
