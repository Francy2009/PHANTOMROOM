#!/usr/bin/env python3
"""Uses a finished program as a person would: a practice conversation in a
terminal, a message, files that arrive and files to send, a hidden one, the
emergency key.

    .github/scripts/try-program.py PROGRAM

The other tests run what cargo builds for them. This one is for the file that
people download: with all the optimisations, without symbols, where a panic ends
the program.

Files are received for real, through the sandbox. Those to send are only made
ready: the other person of `--demo` never accepts them. That they arrive is
checked over the private Tor network, by the tests of phantom-app.

Needs `pyte` (package `python3-pyte`), which is the screen.
"""

import fcntl
import os
import pty
import select
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import termios
import time
from pathlib import Path

import pyte

ROOT = Path(__file__).resolve().parent.parent.parent
SAMPLES = ROOT / "crates/phantom-wasm-cdr/tests"
COLUMNS, ROWS = 110, 45
# The computers of GitHub can be slow.
PATIENCE = 60
RAM = Path("/dev/shm")


class Terminal:
    def __init__(self, program, home):
        self.screen = pyte.Screen(COLUMNS, ROWS)
        self.stream = pyte.ByteStream(self.screen)
        self.open = True
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            fcntl.ioctl(0, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLUMNS, 0, 0))
            os.chdir(home)
            about = {"HOME": str(home), "TERM": "xterm-256color", "LANG": "it_IT.UTF-8", "PATH": "/usr/bin:/bin"}
            os.execve(program, [program, "--demo"], about)

    def text(self):
        lines = (self.screen.buffer[row] for row in range(ROWS))
        return "\n".join("".join(line[x].data for x in range(COLUMNS)).rstrip() for line in lines)

    def read(self, seconds):
        end = time.monotonic() + seconds
        while self.open and (left := end - time.monotonic()) > 0:
            if not select.select([self.fd], [], [], left)[0]:
                return
            try:
                data = os.read(self.fd, 65536)
            except OSError:
                data = b""
            self.open = bool(data)
            self.stream.feed(data)

    def wait_for(self, what, wanted):
        """Until the screen contains `wanted`."""
        end = time.monotonic() + PATIENCE
        while time.monotonic() < end and self.open:
            self.read(0.1)
            if wanted in self.text():
                print(f"ok   {what}", flush=True)
                return
        raise AssertionError(f"{what}: {wanted!r} is not on the screen")

    def press(self, keys):
        os.write(self.fd, keys.encode())
        self.read(0.3)

    def say(self, line):
        self.press(line)
        self.press("\r")

    def end(self):
        """The exit status, once the program has ended by itself."""
        end = time.monotonic() + PATIENCE
        while time.monotonic() < end:
            self.read(0.1)
            pid, status = os.waitpid(self.pid, os.WNOHANG)
            if pid:
                self.pid = None
                return status
        raise AssertionError("it does not end")


def conversation(terminal, home, before):
    documents = home / "documents"
    documents.mkdir()
    shutil.copy(SAMPLES / "pictures/palette.png", documents / "picture.png")
    shutil.copy(SAMPLES / "pictures/baseline.jpg", documents / "photo.jpg")
    shutil.copy(SAMPLES / "documents/libreoffice.pdf", documents / "page.pdf")
    shutil.copy(SAMPLES / "documents/libreoffice.docx", documents / "letter.docx")
    (documents / ".secret.txt").write_text("not for others")

    terminal.wait_for("the home page", "Vai online")
    terminal.press("1")
    terminal.wait_for("the words to compare", "Premi S solo dopo")
    terminal.press("s")
    terminal.wait_for("the chat opens", "Canale cifrato attivo")
    terminal.say("una prova")
    terminal.wait_for("a message arrives", "✓✓ │ una prova")

    terminal.wait_for("a file arrives", "NUOVO FILE")
    terminal.say("/apri 1")
    terminal.wait_for("its text can be read", "all systems nominal")
    terminal.press("\x1b")

    # One tick: it has left the sandbox and waits for the other person.
    for name in ["picture.png", "photo.jpg"]:
        terminal.say(f"/file {documents}/{name}")
        terminal.wait_for(f"{name} is made again, ready to leave", f"✓  {name}")
    terminal.say(f"/file {documents}/.secret.txt")
    terminal.wait_for("a hidden file is refused", "File rifiutato: è nascosto")
    for name in ["page.pdf", "letter.docx"]:
        terminal.say(f"/file {documents}/{name}")
        terminal.wait_for(f"the text of {name} is shown first", "S  invia      N  non inviare")
        assert "Relazione di fisica" in terminal.text(), f"the text of {name} is not there"
        # An answer too quick to have been thought about does not count.
        time.sleep(2)
        terminal.press("S")
        terminal.wait_for(f"the text of {name} is ready to leave", f"✓  {name}.txt")

    # Otherwise finding nothing at the end would prove nothing.
    assert set(os.listdir(RAM)) - before, "the program keeps nothing in /dev/shm: look elsewhere"
    terminal.press("\x1b[24~")
    status = terminal.end()
    assert status == 0, f"F12 ends the program with status {status}"
    print("ok   F12 ends it")
    assert set(os.listdir(RAM)) <= before, "something is left in /dev/shm"
    print("ok   nothing is left in /dev/shm")


def main():
    program = os.path.abspath(sys.argv[1])
    for option, wanted in [("--version", "phantomroom "), ("--licenze", "AGPL"), ("--help", "--demo")]:
        said = subprocess.run([program, option], capture_output=True, text=True, check=True).stdout
        assert wanted in said, f"{option} does not say {wanted!r}"
        print(f"ok   {option}", flush=True)

    before = set(os.listdir(RAM))
    home = Path(tempfile.mkdtemp(prefix="try-"))
    terminal = None
    try:
        terminal = Terminal(program, home)
        conversation(terminal, home, before)
    except AssertionError as error:
        print(f"::error::{error}")
        if terminal:
            print(terminal.text())
        sys.exit(1)
    finally:
        if terminal and terminal.pid:
            os.kill(terminal.pid, signal.SIGKILL)
        shutil.rmtree(home)


if __name__ == "__main__":
    main()
