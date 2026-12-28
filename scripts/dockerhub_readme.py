#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Render the repository README for Docker Hub without a second maintained copy.

README.md -> link long sections -> resolve URLs outside commands -> enforce Hub byte limit
"""

from __future__ import annotations

import re
import sys
from pathlib import Path
from urllib.parse import urlsplit

from scripts.check_docs import github_anchor

_MAX_BYTES = 25_000
# Keep the quick start, command examples and licensing on Hub. Link longer
# background sections by heading so edits cannot silently cut off a command.
_LINK_ONLY = {
    "supported-protocols-assets-and-scan-types",
    "1-harvest-now-decrypt-later",
    "11-plan-the-migration",
    "choose-a-scanner",
    "31-tls-coverage",
    "32-all-14-starttls-modes",
    "33-postgresql-before-and-after",
    "41-breachsafe-cbom-visualizer",
    "42-read-a-certificate-score",
    "51-defectdojo-integration",
    "53-cbom-visualization",
    "54-finding-registry-and-cwe-mappings",
    "55-report-gallery",
    "61-financial-sector-requirements",
    "62-troubleshoot-a-scan-or-ci-job",
    "8-documentation-and-support",
}

_ROOT = Path(__file__).resolve().parents[1]
_GITHUB = "https://github.com/BreachSAFE/qureddy"
_RAW = "https://raw.githubusercontent.com/BreachSAFE/qureddy/main"
_LINK = re.compile(r'(?P<prefix>!\[[^\]\n]*\]\(|\]\(|(?:href|src|srcset)=")(?P<target>[^"\s)]+)')


def _absolute(target: str, *, image: bool = False) -> str:
    if target.startswith("#"):
        return f"{_GITHUB}/blob/main/README.md{target}"
    if urlsplit(target).scheme or target.startswith("//"):
        return target
    base = _RAW if image else f"{_GITHUB}/blob/main"
    return f"{base}/{target.removeprefix('./')}"


def _link(match: re.Match[str]) -> str:
    prefix = match["prefix"]
    image = prefix.startswith(("![", "src=", "srcset="))
    return prefix + _absolute(match["target"], image=image)


def _overview(markdown: str) -> str:
    """Replace complete sections with their GitHub links to fit the Hub byte limit."""
    sections = re.split(r"(?m)(?=^#{2,3} )", markdown)
    for i, section in enumerate(sections):
        if "```" in section:
            continue
        title = section.partition("\n")[0].lstrip("# ")
        anchor = github_anchor(title)
        if anchor == "contents":
            sections[i] = (
                "[Complete README on GitHub](#contents) · "
                "[Docker quick start](#2-docker-quick-start)\n\n"
            )
        elif anchor in _LINK_ONLY:
            sections[i] = f"[{title}](#{anchor})\n\n"
    return "".join(sections)


def render(markdown: str) -> str:
    """Keep fenced commands byte-for-byte while resolving Markdown and HTML links."""
    parts = _overview(markdown).split("```")
    for i in range(0, len(parts), 2):
        parts[i] = _LINK.sub(_link, parts[i])
    result = "```".join(parts)
    if len(result.encode("utf-8")) > _MAX_BYTES:
        raise ValueError("Docker Hub overview exceeds 25,000 bytes. Link another section.")
    return result


if __name__ == "__main__":
    overview = render((_ROOT / "README.md").read_text(encoding="utf-8"))
    sys.stdout.buffer.write(overview.encode("utf-8"))
