#!/usr/bin/env python3
"""Writes crates/phantom-app/NOTICES.txt, which `phantomroom --licenze` prints: the
licence of phantomroom, and those of everything that others wrote and is inside
it.

    scripts/notices.py            writes the file
    scripts/notices.py --check    fails if the file is not up to date

It also fails if a library cannot be used together with the AGPL. The sources
of the libraries must be there already (cargo fetch --locked, for both
workspaces). Some are published without the text of their licence: it is in
scripts/notices, copied from their repositories, with that of the standard
library of Rust.
"""

import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
COLLECTED = ROOT / "scripts/notices"
OUTPUT = ROOT / "crates/phantom-app/NOTICES.txt"
SOURCE = "https://github.com/Francy2009/PHANTOMROOM"

# The program, and the decoder of files that it carries and runs in a sandbox.
WORKSPACES = [
    ("crates/phantom-app/Cargo.toml", "x86_64-unknown-linux-gnu"),
    ("wasm-guests/cdr-guest/Cargo.toml", "wasm32-unknown-unknown"),
]

# https://www.gnu.org/licenses/license-list.html
COMPATIBLE_WITH_THE_AGPL = {
    "0BSD",
    "Apache-2.0",
    "Apache-2.0 WITH LLVM-exception",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "BSL-1.0",
    "CC0-1.0",
    "ISC",
    "MIT",
    "MIT-0",
    "MPL-2.0",
    "Unicode-3.0",
    "Unlicense",
    "Zlib",
}

# Start of the address of the repository, and file in scripts/notices.
PUBLISHED_WITHOUT_TEXT = {
    "https://github.com/bytecodealliance/wasm-tools": "wasmparser.txt",
    "https://github.com/dropbox/rust-alloc-no-stdlib": "alloc-stdlib.txt",
    "https://github.com/reem/rust-void": "void.txt",
    "https://github.com/rust-amplify/amplify-num": "amplify_num.txt",
    "https://github.com/rust-bakery/cookie-factory": "cookie-factory.txt",
    "https://github.com/wasmi-labs/wasmi": "wasmi.txt",
    "https://gitlab.torproject.org/tpo/core/arti": "arti.txt",
}

NOTICE = re.compile(r"(licen[cs]e|copying|copyright|notice|unlicense)", re.IGNORECASE)

INTRODUCTION = f"""\
phantomroom, a chat for two people in the terminal.
Copyright (C) 2026 PHANTOMROOM Contributors
Source code: {SOURCE}

It is free software: you can redistribute it and/or modify it under the terms
of the GNU Affero General Public License as published by the Free Software
Foundation, either version 3 of the License, or (at your option) any later
version. It is distributed in the hope that it will be useful, but WITHOUT ANY
WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A
PARTICULAR PURPOSE.

Part 1 is the text of that licence. phantomroom also contains the work of
others, under licences that allow it: it is listed in part 2, with the number
of the texts of part 3 that apply to it. Where a library lets choose between
MIT and Apache-2.0, it is used under MIT, and only that text is here.
"""

NOT_LIBRARIES = """\
SQLite, inside libsqlite3-sys, is in the public domain:
https://www.sqlite.org/copyright.html

The words of the codes are the "long" list for passphrases by Joseph Bonneau,
Electronic Frontier Foundation (https://www.eff.org/dice), under the licence
Creative Commons Attribution 4.0 International
(https://creativecommons.org/licenses/by/4.0/). What changed: the numbers of
the dice are gone, and four words have no hyphen (dropdown, felttip, tshirt,
and yoyos instead of yo-yo).

option-ext is under the Mozilla Public License 2.0, unchanged: its source code
is at https://crates.io/crates/option-ext, like that of every library listed
below, at https://crates.io/crates/NAME/VERSION.
"""


def run(*command):
    return subprocess.run(
        command, cwd=ROOT, check=True, stdout=subprocess.PIPE, text=True
    ).stdout


def linked_libraries():
    """What cargo links, without what only runs while compiling."""
    libraries = {}
    for manifest, target in WORKSPACES:
        where = ["--locked", "--manifest-path", manifest]
        metadata = json.loads(run("cargo", "metadata", "--format-version=1", *where))
        packages = {(p["name"], "v" + p["version"]): p for p in metadata["packages"]}
        tree = run(
            *["cargo", "tree", *where, "--target", target],
            *["--edges=normal,no-proc-macro", "--prefix=none", "--format={p}"],
        )
        for line in filter(None, tree.splitlines()):
            package = packages[tuple(line.split()[:2])]
            if package["source"]:
                libraries[package["name"], package["version"]] = package
    return [libraries[key] for key in sorted(libraries)]


def can_be_used(licence):
    """Whether a licence such as "(MIT OR Zlib) AND ISC" allows the AGPL."""
    logic = {"(": "(", ")": ")", "AND": "and", "OR": "or"}
    words = re.findall(r"[()]|[\w.-]+(?: WITH [\w.-]+)?", licence.replace("/", " OR "))
    allowed = (logic.get(w, str(w in COMPATIBLE_WITH_THE_AGPL)) for w in words)
    return eval(" ".join(allowed) or "False")


def same(text):
    """Texts that differ only in how the lines break are the same."""
    return " ".join(text.split())


def texts_of(package):
    folder = Path(package["manifest_path"]).parent
    found = sorted(p for p in folder.rglob("*") if NOTICE.match(p.name) and p.is_file())
    if not found:
        repository = package["repository"] or ""
        found = [
            COLLECTED / name
            for start, name in PUBLISHED_WITHOUT_TEXT.items()
            if repository.startswith(start)
        ]
    texts = [p.read_text("utf-8", "replace").strip("\n") for p in found]
    choices = re.split(r" OR |/", package["license"] or "")
    if "MIT" in choices and any("Permission is hereby granted" in t for t in texts):
        texts = [t for t in texts if not same(t).startswith("Apache License")]
    return texts


def notices():
    problems, rows, users = [], [], {}
    rust = (COLLECTED / "rust-standard-library.txt").read_text("utf-8").rstrip("\n")
    version = rust.splitlines()[0]
    if version.split()[1] != run("rustc", "--version").split()[1]:
        problems.append(f"scripts/notices/rust-standard-library.txt is about {version}")
    for package in linked_libraries():
        name = f"{package['name']} {package['version']}"
        texts = texts_of(package)
        if not texts:
            problems.append(f"{name}: no licence text, add it to scripts/notices")
        if not can_be_used(package["license"] or ""):
            problems.append(f"{name}: not compatible with the AGPL: {package['license']}")
        texts = {same(text): text for text in texts}
        for key, text in texts.items():
            users.setdefault(key, (text, []))[1].append(name)
        rows.append((name, package["license"], list(texts)))
    if problems:
        sys.exit("\n".join(problems))

    numbers = {text: number for number, text in enumerate(users, 2)}
    line = "=" * 79
    out = [INTRODUCTION, line, "1. THE LICENCE OF phantomroom", line, ""]
    out += [(ROOT / "LICENSE").read_text("utf-8").strip("\n"), ""]
    out += [line, "2. THE WORK OF OTHERS INSIDE phantomroom", line, ""]
    out += [NOT_LIBRARIES, f"The standard library of {version}: text 1", ""]
    for name, licence, texts in rows:
        which = ", ".join(str(numbers[text]) for text in texts)
        out.append(f"{name} ({licence}): text {which}")
    out += ["", line, "3. THE TEXTS", line, ""]
    out += [f"---- 1: the standard library of {version}", "", rust, ""]
    for number, (text, names) in enumerate(users.values(), 2):
        out += [f"---- {number}: {', '.join(names)}", "", text, ""]
    return "\n".join(line.rstrip() for line in "\n".join(out).splitlines()) + "\n"


def main():
    text = notices()
    if sys.argv[1:] == ["--check"]:
        if not OUTPUT.exists() or OUTPUT.read_text("utf-8") != text:
            sys.exit("NOTICES.txt is not up to date: run scripts/notices.py")
        print("NOTICES.txt is up to date")
    elif sys.argv[1:]:
        sys.exit(__doc__)
    else:
        OUTPUT.write_text(text, "utf-8")
        print(f"{OUTPUT.relative_to(ROOT)}: {len(text)} characters")


main()
