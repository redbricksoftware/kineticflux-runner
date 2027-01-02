#!/usr/bin/env python3
"""Write THIRD_PARTY_NOTICES.txt: every library in the released program, with its licence text.

Usage: tools/third-party-notices.py [--check]
--check writes nothing and fails when the file is out of date (used on every pull request).
Run `cargo fetch` first: the licence texts come from the downloaded crates.
"""
import json
import re
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "THIRD_PARTY_NOTICES.txt"
PROGRAMS = ["kf-worker", "kf-native-helper"]
TARGETS = ["x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu", "aarch64-apple-darwin"]
# Where a crate offers a choice, we take the first of these.
CHOICE = ["MIT", "Apache-2.0", "BSD-3-Clause", "BSD-2-Clause", "ISC", "Zlib"]
# Licences we accept. Anything else stops this script, so that a person looks at it first.
ACCEPTED = {
    "MIT", "MIT-0", "Apache-2.0", "Apache-2.0 WITH LLVM-exception", "BSD-2-Clause", "BSD-3-Clause",
    "ISC", "Zlib", "Unicode-3.0", "0BSD", "CDLA-Permissive-2.0", "MPL-2.0",
}
LICENCE_FILE = re.compile(r"(?i)^(licen[cs]e|copying|copyright|notice|unlicense)")
LINE = "=" * 88

INTRO = """THIRD-PARTY NOTICES OF THE KINETICFLUX RUNNER

The KineticFlux runner itself is licensed under the Elastic License 2.0 (see LICENSE). It
contains, or is delivered with, the work of other people listed here. Each part keeps its own
licence, and the Elastic License 2.0 does not limit the rights that those licences give you.

This file is written by tools/third-party-notices.py. Do not edit it by hand.


1. LIBVIPS, UNDER THE GNU LESSER GENERAL PUBLIC LICENSE (LGPL) VERSION 3

The runner uses libvips to resize images. libvips, and the libraries fribidi, glib, libexif,
libheif, librsvg, pango and proxy-libintl inside the same file, are covered by the LGPL. They
are Copyright (c) their authors; the notices are in part 3. The full texts of the LGPL version 3
and of the GNU General Public License version 3, which it builds on, are at the end of this file.

- The library is a separate shared file, not a part of our program: lib/libvips-cpp.so.8.18.8 on
  Linux, lib/libvips-cpp.8.18.8.dylib on macOS. We did not change it. It is the file that the
  package @img/sharp-libvips, version 1.3.5, delivers.
- You may replace it. Put your own build of the same interface (libvips-cpp 8.18) in its place
  under the same name; the program kf-native-helper beside it loads whatever file is there. On
  macOS, sign your file first: codesign --force --sign - <file>.
- You may change the library for your own use, and you may reverse engineer kf-native-helper to
  find faults in such changes. Nothing in the Elastic License 2.0 takes this right away.
- The complete source code of the library, with the scripts that build it, is offered at the same
  place as each release that contains it: the file kineticflux-runner-native-sources.tar on
  the release page, https://github.com/redbricksoftware/kineticflux-runner/releases. The same
  collection can be made with tools/fetch-native-sources.sh.
- cairo, also inside that file, is covered by the Mozilla Public License 1.1. Its source code is in
  the same collection.

The libraries inside libvips-cpp, and their versions:
"""


def packages():
    """The crates that are linked into the programs, on any platform that we release."""
    found = {}
    for target in TARGETS:
        meta = json.loads(subprocess.check_output(
            ["cargo", "metadata", "--locked", "--offline", "--format-version", "1", "--filter-platform", target],
            cwd=ROOT,
        ))
        by_id = {p["id"]: p for p in meta["packages"]}
        nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
        todo = [p["id"] for p in meta["packages"] if p["name"] in PROGRAMS]
        seen = set()
        while todo:
            pid = todo.pop()
            if pid in seen:
                continue
            seen.add(pid)
            if by_id[pid]["source"]:
                found[pid] = by_id[pid]
            # Build tools and test libraries are not in the program.
            todo += [d["pkg"] for d in nodes[pid]["deps"] if any(k["kind"] is None for k in d["dep_kinds"])]
    return sorted(found.values(), key=lambda p: (p["name"], p["version"]))


def expression(package):
    """Old crates write a slash where the others write OR."""
    return re.sub(r" ?/ ?", " OR ", package["license"])


def chosen(package):
    """The licences that apply to us: all parts of an AND, one part of an OR."""
    parts = []
    for both in re.split(r" AND (?![^(]*\))", expression(package)):
        either = re.split(r" OR ", both.strip("()"))
        parts.append(next((c for c in CHOICE if c in either), either[0]))
    unknown = [p for p in parts if p not in ACCEPTED]
    if unknown:
        sys.exit(f"{package['name']} {package['version']}: look at this licence first: {package['license']}")
    return list(dict.fromkeys(parts))


def texts(package, licences, standard):
    """The licence files of a crate. With a choice, only the chosen one, and always a NOTICE."""
    folder = Path(package["manifest_path"]).parent
    files = sorted(f for f in folder.iterdir() if f.is_file() and LICENCE_FILE.match(f.name))
    if len(licences) == 1 and " OR " in expression(package):
        word = licences[0].split("-")[0].lower()
        ours = [f for f in files if word in f.name.lower()]
        files = ours + [f for f in files if f.name.lower().startswith("notice") and f not in ours] if ours else files
    if files:
        return [f.read_text(errors="replace").strip() for f in files]
    return [standard[licence] for licence in licences]


def crates_part():
    found = packages()
    # Some crates name their licence but leave the text out; they get the standard text.
    def text_of(name, file):
        package = next(p for p in found if p["name"] == name)
        return (Path(package["manifest_path"]).parent / file).read_text().strip()

    mit = text_of("serde", "LICENSE-MIT")
    standard = {
        "MIT": mit,
        "Apache-2.0": text_of("serde", "LICENSE-APACHE"),
        "Apache-2.0 WITH LLVM-exception": text_of("wasmtime", "LICENSE"),
        "BSD-3-Clause": text_of("alloc-no-stdlib", "LICENSE"),
    }
    groups = defaultdict(list)
    table = []
    for package in found:
        licences = chosen(package)
        line = f"{package['name']} {package['version']}"
        table.append(f"  {line:<44} {' AND '.join(licences)}")
        authors = ", ".join(a.split(" <")[0] for a in package["authors"])
        for text in texts(package, licences, standard):
            groups[text].append(f"{line} ({authors})" if authors and "opyright" not in text else line)
    out = ["\n".join(table)]
    for text, names in sorted(groups.items(), key=lambda g: g[1]):
        out.append(f"{LINE}\n" + "\n".join(names) + f"\n{LINE}\n\n{text}")
    return "\n\n".join(out)


def files_part(folder):
    return "\n\n".join(
        f"{LINE}\n{f.stem}\n{LINE}\n\n{f.read_text(errors='replace').strip()}"
        for f in sorted((ROOT / "licenses" / folder).iterdir())
    )


def notices():
    versions = json.loads((ROOT / "licenses/libvips-versions.json").read_text())
    return "\n".join([
        INTRO,
        "\n".join(f"  {name:<16} {version}" for name, version in versions.items()),
        "\n\n2. PDFIUM\n",
        "The runner reads the text of PDF files with PDFium (chromium/8179), delivered as a separate",
        "shared file in vendor/pdfium. It is the build of github.com/bblanchon/pdfium-binaries.\n",
        files_part("pdfium"),
        "\n\n3. LICENCE TEXTS OF THE LIBRARIES INSIDE LIBVIPS-CPP\n",
        files_part("native"),
        "\n\n4. JAVASCRIPT AND DATA INSIDE THE PROGRAM\n",
        "The sandbox for users' JavaScript is QuickJS-ng 0.19.0, compiled to WebAssembly with wasi-libc.",
        "Inside it run Handlebars 4.7.10, Ajv 8.21.0 and ajv-formats 3.0.1 with the libraries",
        "they use. The table of HTML names comes from the package entities, the table of symbol",
        "fonts from dingbat-to-unicode and mammoth, the table of file types from nodemailer. Time zone names come from the tz database,",
        "which is in the public domain.\n",
        files_part("embedded"),
        "\n\n5. RUST LIBRARIES\n",
        "The Rust standard library, Copyright (c) The Rust Project Contributors, is used under the MIT",
        "licence, and the following crates under the licences named beside them.\n",
        crates_part(),
        "\n\n6. THE GNU LICENCES\n",
        (ROOT / "licenses/LGPL-3.0.txt").read_text(),
        LINE,
        (ROOT / "licenses/GPL-3.0.txt").read_text(),
    ])


if __name__ == "__main__":
    text = notices()
    if sys.argv[1:] == ["--check"]:
        if not OUT.exists() or OUT.read_text() != text:
            sys.exit("THIRD_PARTY_NOTICES.txt is out of date. Run tools/third-party-notices.py and commit the result.")
    else:
        OUT.write_text(text)
