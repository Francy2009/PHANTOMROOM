#!/usr/bin/env python3
"""Drives one PhantomRoom tor-host / tor-join session over a Chutney network.

Usage: session.py PHANTOMROOM_BINARY MAILBOX MAILBOX MAILBOX
       session.py PHANTOMROOM_BINARY --local     (same script, direct TCP;
                                                   checks the driver itself)

PHANTOMROOM_TEST_TOR_NETWORK must point at Chutney's net/nodes/arti.toml and
the binary must be built with `--features test-network`.  Exits 0 only if
both sides derive the same SAS, open the room and exchange a message in each
direction; prints both transcripts either way.
"""

import re
import subprocess
import sys
import threading
import time

BUNDLE = re.compile(r"^    (PHANTOM1\S+)$", re.M)
ROOM_CODE = re.compile(r"^    (\d+-[a-z-]+)$", re.M)
SAS = re.compile(r"SAFETY CODE \(SAS\): (.+)$", re.M)


class Peer:
    def __init__(self, name, argv):
        self.name = name
        self.lines = []
        self.lock = threading.Lock()
        self.proc = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
        )
        threading.Thread(target=self._pump, daemon=True).start()

    def _pump(self):
        for line in self.proc.stdout:
            with self.lock:
                self.lines.append(line)
            print(f"{self.name:>4} | {line}", end="", flush=True)

    def text(self):
        with self.lock:
            return "".join(self.lines)

    def send(self, line):
        self.proc.stdin.write(line + "\n")
        self.proc.stdin.flush()

    def wait_for(self, pattern, timeout):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            match = re.search(pattern, self.text(), re.M)
            if match:
                return match
            if self.proc.poll() is not None:
                break
            time.sleep(0.2)
        raise TimeoutError(f"{self.name}: no {pattern!r} within {timeout}s")

    def stop(self):
        if self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait()


def main():
    binary, rest = sys.argv[1], sys.argv[2:]
    common = ["--no-usb-guard", "--gear", "burst"]
    if rest == ["--local"]:
        host_argv = [binary, "host", "--listen", "127.0.0.1:9677"]
        join_argv = [binary, "join", "--connect", "127.0.0.1:9677"]
        secret = ROOM_CODE
    elif len(rest) == 3:
        host_argv = [binary, "tor-host"]
        for mailbox in rest:
            host_argv += ["--mailbox", mailbox]
        join_argv = [binary, "tor-join"]
        secret = BUNDLE
    else:
        sys.exit(__doc__)
    host = Peer("host", host_argv + common)
    join = None
    try:
        # Over Tor, Arti has to bootstrap and publish the onion descriptor
        # before the bundle appears.
        token = host.wait_for(secret.pattern, 300).group(1)
        join = Peer("join", join_argv + common)
        join.send(token)

        host_sas = host.wait_for(SAS.pattern, 240).group(1).strip()
        join_sas = join.wait_for(SAS.pattern, 60).group(1).strip()
        if host_sas != join_sas:
            raise AssertionError(f"SAS mismatch: {host_sas!r} != {join_sas!r}")

        host.send("/confirm")
        join.send("/confirm")
        host.wait_for(r"the room is open", 60)
        join.wait_for(r"the room is open", 60)

        host.send("hello from the host")
        join.wait_for(r"peer │ hello from the host", 120)
        join.send("hello back from the joiner")
        host.wait_for(r"peer │ hello back from the joiner", 120)

        host.send("/panic")
        join.wait_for(r"peer triggered a panic wipe", 120)
        print("\nOK: session completed")
    finally:
        host.stop()
        if join is not None:
            join.stop()


if __name__ == "__main__":
    try:
        main()
    except (AssertionError, TimeoutError) as error:
        print(f"\nFAIL: {error}", file=sys.stderr)
        sys.exit(1)
