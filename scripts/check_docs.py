# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Validate the first-party Markdown documentation contract.

The check is intentionally dependency-free so contributors can run it before
opening a pull request. Markdown style is checked separately with
markdownlint; this script verifies the QuReddy-specific promises that generic
linters cannot: a numbered contents list and working links within and across pages.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from collections import Counter
from collections.abc import Iterator
from pathlib import Path
from urllib.parse import unquote

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
EXCLUDED_PREFIXES = (".github/", "tests/conformance/schemas/")
ANCHOR_LINK = re.compile(r"\]\(#([^)\s]+)\)")
PAGE_LINK = re.compile(r"\]\(((?!/)[^\s:#?)]+\.md)(?:#([^)\s]*))?\)")
FENCE = re.compile(r"^\s*(`{3,}|~{3,})")
HEADING = re.compile(r"^(#{1,6})\s+(.+?)\s*#*\s*$")
#: An explicit in-page target, as a figure or table caption declares it.
HTML_ANCHOR = re.compile(r"<a\s+(?:id|name)=[\"']([^\"']+)[\"']")
ORDERED_ITEM = re.compile(r"^\d+\.\s+\[[^]]+\]\(#[-\w.]+\)$")


def tracked_markdown_files() -> list[Path]:
    """Return tracked Markdown files present in the working tree, including link targets."""
    git = shutil.which("git")
    if git is None:
        raise RuntimeError("git is required to enumerate tracked documentation")
    result = subprocess.run(  # noqa: S603 - resolved Git executable; fixed arguments
        # Containerized CI can check out the workspace under a different UID.
        # Scope Git's trust exception to this resolved repository only; never
        # use the global wildcard form.
        [git, "-c", f"safe.directory={REPOSITORY_ROOT}", "ls-files", "*.md"],
        cwd=REPOSITORY_ROOT,
        check=True,
        capture_output=True,
        text=True,
    )
    return [
        REPOSITORY_ROOT / filename
        for filename in result.stdout.splitlines()
        if (REPOSITORY_ROOT / filename).is_file()
    ]


def github_anchor(text: str) -> str:
    """Create the GitHub-compatible anchor used by this repository's headings."""
    text = re.sub(r"`([^`]+)`", r"\1", text)
    text = re.sub(r"\[([^]]+)\]\([^)]+\)", r"\1", text)
    text = text.lower().strip()
    text = re.sub(r"[^\w\s-]", "", text)
    # GitHub preserves literal hyphens and turns each whitespace character into
    # a hyphen. For example, ``[0.2.13] - 2026-08-04`` becomes
    # ``0213---2026-08-04``.
    return re.sub(r"\s", "-", text).strip("-")


def prose_lines(lines: list[str]) -> Iterator[tuple[int, str]]:
    """Keep source line numbers while excluding fenced examples from link checks."""
    fence = ""
    for number, line in enumerate(lines, start=1):
        match = FENCE.match(line)
        if fence:
            if match and match[1].startswith(fence) and not line[match.end() :].strip():
                fence = ""
        elif match:
            fence = match[1]
        else:
            yield number, line


def headings(lines: list[str]) -> set[str]:
    """Collect rendered anchors, ignoring Markdown inside fenced code blocks.

    Headings and explicit ``<a id=...>`` targets both render as in-page
    anchors, so a figure caption that declares its own target resolves the
    same way a heading does.
    """
    anchors: list[str] = []
    explicit: set[str] = set()
    for _, line in prose_lines(lines):
        match = HEADING.match(line)
        if match:
            anchors.append(github_anchor(match.group(2)))
        explicit.update(HTML_ANCHOR.findall(line))

    counts: Counter[str] = Counter()
    rendered: set[str] = set(explicit)
    for anchor in anchors:
        suffix = counts[anchor]
        rendered.add(anchor if suffix == 0 else f"{anchor}-{suffix}")
        counts[anchor] += 1
    return rendered


def validate_contents(relative: Path, lines: list[str]) -> list[str]:
    """Check the first numbered list under Contents."""
    errors: list[str] = []

    try:
        contents_index = lines.index("## Contents")
    except ValueError:
        return [f"{relative}: missing required '## Contents' section"]

    toc_items: list[str] = []
    for line in lines[contents_index + 1 :]:
        if not line.strip():
            if toc_items:
                break
            continue
        if ORDERED_ITEM.match(line):
            toc_items.append(line)
            continue
        if toc_items:
            break

    if not toc_items:
        errors.append(f"{relative}: Contents must start with a numbered local-link list")
    elif [int(item.split(".", 1)[0]) for item in toc_items] != list(range(1, len(toc_items) + 1)):
        errors.append(f"{relative}: Contents numbering must be consecutive, starting at 1")

    return errors


def validate_documents(root: Path, paths: list[Path]) -> list[str]:
    """Resolve relative Markdown links only against the tracked document set.

    A section can move to another page while both contents lists remain valid.
    Check references from other files using the same heading IDs as local links.
    """
    documents = {path: path.read_text(encoding="utf-8").splitlines() for path in paths}
    anchors = {path: headings(lines) for path, lines in documents.items()}
    errors: list[str] = []
    for path, lines in documents.items():
        relative = path.relative_to(root)
        # Templates and vendored material can be destinations without following our page format.
        if relative.as_posix().startswith(EXCLUDED_PREFIXES):
            continue
        errors.extend(validate_contents(relative, lines))
        for number, line in prose_lines(lines):
            for anchor in ANCHOR_LINK.findall(line):
                if anchor not in anchors[path]:
                    errors.append(f"{relative}:{number}: unresolved local anchor '#{anchor}'")
            for filename, fragment in PAGE_LINK.findall(line):
                target = Path(os.path.normpath(path.parent / unquote(filename)))
                if target not in anchors:
                    errors.append(f"{relative}:{number}: missing page '{filename}'")
                elif fragment and unquote(fragment) not in anchors[target]:
                    errors.append(
                        f"{relative}:{number}: unresolved section '{filename}#{fragment}'"
                    )
    return errors


def main() -> int:
    """Run the documentation contract check."""
    errors = validate_documents(REPOSITORY_ROOT, tracked_markdown_files())
    if errors:
        print("Documentation contract failed:", file=sys.stderr)
        print("\n".join(f"- {error}" for error in errors), file=sys.stderr)
        return 1
    print("Documentation contract passed: numbered contents and Markdown links are valid.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
