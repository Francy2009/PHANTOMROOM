# Tor end-to-end test (Chutney)

`run.sh` builds a private Tor network on the local machine with
[Chutney](https://gitlab.torproject.org/tpo/core/chutney) — three directory
authorities, five relays and three onion services that front three
`phantom-mailboxd` blind mailboxes — and runs one real `tor-host` /
`tor-join` session through it: Arti bootstrap, onion service with restricted
discovery, quorum rendezvous through the mailboxes, hybrid PQ handshake, SAS,
chat in both directions and a panic wipe.

```sh
git clone https://gitlab.torproject.org/tpo/core/chutney.git /tmp/chutney
CHUTNEY_PATH=/tmp/chutney tests/chutney/run.sh
```

Requirements: `tor` and `tor-gencert` (Debian/Ubuntu package `tor`), Python 3.

The binary used here is built with the test-only `test-network` feature.
It reads `PHANTOMROOM_TEST_TOR_NETWORK` (Chutney's `net/nodes/arti.toml`)
and replaces the real Tor directory authorities with the test network's.
**Never ship a binary built with that feature**: release builds do not
contain the code at all.

`session.py BINARY --local` runs the same conversation over direct TCP; it
is a quick way to check the driver itself without Tor.

The `tor-test-network` workflow runs this weekly, on demand, and on pull
requests that touch the Tor code.
