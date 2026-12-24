"""Writes the licence notices of what is built into a release download.

    python3 scripts/notices.py <crate> <target triple> <output file>

Lists the Rust libraries the crate depends on for that target and, for the
window, the npm libraries in its screens (run `npm ci` first), each with the
licence files its package carries.
"""

import json
import pathlib
import re
import shutil
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCREENS = ROOT / "crates" / "plico-gui"
NOTICE = re.compile(r"(licen[cs]e|copying|copyright|notice|unlicense)", re.I)


MIT = """Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE."""


def run(command, folder):
    return subprocess.run(
        command, cwd=folder, check=True, capture_output=True, encoding="utf-8"
    ).stdout


def texts(folder):
    """The licence files directly in a package, or in its licenses folder."""
    found = [p for p in folder.iterdir() if NOTICE.match(p.name)]
    files = [p for p in found if p.is_file()]
    for directory in (p for p in found if p.is_dir()):
        files += [p for p in directory.iterdir() if p.is_file()]
    return [
        p.read_text(encoding="utf-8", errors="replace").strip()
        for p in sorted(files)
    ]


def rust(crate, target):
    metadata = json.loads(
        run(
            ["cargo", "metadata", "--locked", "--format-version", "1",
             "--filter-platform", target],
            ROOT,
        )
    )
    packages = {package["id"]: package for package in metadata["packages"]}
    nodes = {node["id"]: node for node in metadata["resolve"]["nodes"]}
    waiting = [i for i, p in packages.items() if p["name"] == crate]
    seen = set()
    while waiting:
        current = waiting.pop()
        if current in seen:
            continue
        seen.add(current)
        for dependency in nodes[current]["deps"]:
            # Build and test dependencies do not end up in the program.
            if any(kind["kind"] is None for kind in dependency["dep_kinds"]):
                waiting.append(dependency["pkg"])
    for identifier in seen:
        package = packages[identifier]
        if package["source"] is None:  # Plico's own crates
            continue
        yield (
            f"{package['name']} {package['version']}",
            package["license"] or "see the text",
            package["repository"] or "https://crates.io/crates/" + package["name"],
            texts(pathlib.Path(package["manifest_path"]).parent),
            ", ".join(package["authors"]),
        )


def npm():
    listed = run(
        [shutil.which("npm"), "ls", "--omit=dev", "--omit=optional", "--all",
         "--parseable"], SCREENS
    )
    for line in listed.splitlines()[1:]:
        folder = pathlib.Path(line)
        # An optional package that was left out is still listed by some npm
        # versions. It is not in the screens.
        # The @napi-rs ones draw PDFs outside a browser; the screens do not.
        if not (folder / "package.json").is_file() or "@napi-rs" in folder.parts:
            continue
        package = json.loads((folder / "package.json").read_text(encoding="utf-8"))
        author = package.get("author", "")
        yield (
            f"{package['name']} {package['version']}",
            package.get("license", "see the text"),
            "https://www.npmjs.com/package/" + package["name"],
            texts(folder),
            author.get("name", "") if isinstance(author, dict) else author,
        )


def main():
    crate, target, output = sys.argv[1:]
    libraries = list(rust(crate, target))
    if crate == "plico-gui":
        libraries += npm()
    libraries.sort()

    listing, users, bare = [], {}, []
    mit, elsewhere = [], []
    for name, licence, source, found, authors in libraries:
        listing.append(f"{name}\n  {licence}\n  {source}")
        # What to give for a package that carries no licence file.
        if not found:
            if "Apache-2.0" in licence and " AND " not in licence:
                bare.append(name)
            elif "MIT" in licence and " AND " not in licence:
                mit.append(f"{name}: Copyright (c) {authors or 'its authors'}")
            else:
                elsewhere.append(f"{name} ({licence}): {source}")
        for text in found:
            users.setdefault(text, []).append(name)

    parts = [
        "Plico is built with the libraries below, each under its own licence.",
        "Their source is at the addresses given.",
        "\n".join(listing),
    ]
    if crate == "plico-gui":
        parts.append(
            "The window's PDFs use the Roboto font, by Google, under the Apache "
            "License 2.0 (see LICENSE-APACHE)."
        )
    if bare:
        parts.append(
            "These packages carry no licence file. They are used here under the "
            "Apache License 2.0, in LICENSE-APACHE:\n  " + "\n  ".join(bare)
        )
    if mit:
        parts.append(
            "These packages carry no licence file. They are under the MIT "
            "License:\n  " + "\n  ".join(mit) + "\n\n" + MIT
        )
    if elsewhere:
        parts.append(
            "These packages carry no licence file. Their licence is with their "
            "source:\n  " + "\n  ".join(elsewhere)
        )
        print(f"text not included: {'; '.join(elsewhere)}", file=sys.stderr)
    for text, names in users.items():
        parts.append("=" * 72 + "\n" + ", ".join(names) + "\n\n" + text)
    pathlib.Path(output).write_text("\n\n".join(parts) + "\n", encoding="utf-8")
    print(f"{output}: {len(libraries)} libraries")


if __name__ == "__main__":
    main()
