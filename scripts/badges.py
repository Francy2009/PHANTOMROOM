#!/usr/bin/env python3
"""Draws the badges of the README, in docs/images/badges. The version, the
licence and the Rust version are the ones of Cargo.toml.

    scripts/badges.py            draws them
    scripts/badges.py --check    fails if one is not up to date, or if the tag
                                 being released is not the one on the badge

Files, and not shields.io: that service cannot see a private repository, and
nobody else has to know who opens the page.
"""

import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FOLDER = ROOT / "docs/images/badges"

BLUE, GREY, ORANGE, PURPLE = "#0b6e8a", "#57606a", "#b04a00", "#6b4fd8"

# Every letter of a monospaced font is this wide, at 11 pixels.
LETTER = 6.6
MARGIN = 7

BADGE = """\
<svg xmlns="http://www.w3.org/2000/svg" width="{width:g}" height="22" role="img" aria-label="{name}: {value}">
<title>{name}: {value}</title>
<clipPath id="r"><rect width="{width:g}" height="22" rx="5"/></clipPath>
<g clip-path="url(#r)"><path fill="#24292f" d="M0 0h{left:g}v22H0z"/><path fill="{colour}" d="M{left:g} 0h{right:g}v22H{left:g}z"/></g>
<g fill="#fff" font-family="ui-monospace,SFMono-Regular,Menlo,Consolas,'Liberation Mono',monospace" font-size="11">
<text x="{margin}" y="15" textLength="{name_width:g}">{name}</text>
<text x="{value_at:g}" y="15" font-weight="bold" textLength="{value_width:g}">{value}</text>
</g>
</svg>
"""


def badge(name, value, colour):
    name_width, value_width = (round(len(text) * LETTER, 1) for text in (name, value))
    left, right = name_width + 2 * MARGIN, value_width + 2 * MARGIN
    return BADGE.format(
        name=name,
        value=value,
        colour=colour,
        margin=MARGIN,
        name_width=name_width,
        value_width=value_width,
        value_at=left + MARGIN,
        left=left,
        right=right,
        width=left + right,
    )


def badges():
    manifest = (ROOT / "Cargo.toml").read_text("utf-8")
    package = manifest.split("[workspace.package]")[1].split("\n[")[0]
    fields = dict(re.findall(r'^([a-z-]+) = "(.+)"$', package, re.MULTILINE))
    tag = f"v{fields['version']}"
    return tag, {
        "tag.svg": badge("tag", tag, BLUE),
        "licence.svg": badge("licence", fields["license"], GREY),
        "rust.svg": badge("rust", f"{fields['rust-version']}+", GREY),
        "linux.svg": badge("linux x86-64", "6.2+", GREY),
        "network.svg": badge("network", "only Tor", PURPLE),
        "audit.svg": badge("professional audit", "none", ORANGE),
    }


def main():
    tag, wanted = badges()
    if sys.argv[1:] == ["--check"]:
        for name, text in wanted.items():
            file = FOLDER / name
            if not file.exists() or file.read_text("utf-8") != text:
                sys.exit(f"{name} is not up to date: run scripts/badges.py")
        released = os.environ.get("GITHUB_REF_NAME")
        if os.environ.get("GITHUB_REF_TYPE") == "tag" and released != tag:
            sys.exit(f"the tag is {released}, but Cargo.toml and the badge say {tag}")
    elif sys.argv[1:]:
        sys.exit(__doc__)
    else:
        FOLDER.mkdir(parents=True, exist_ok=True)
        for name, text in wanted.items():
            (FOLDER / name).write_text(text, "utf-8")
            print((FOLDER / name).relative_to(ROOT))


main()
