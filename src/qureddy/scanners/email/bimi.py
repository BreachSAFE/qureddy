# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""BIMI draft §4.3 → default assertion, optional HTTPS logo and static SVG checks.

The domain controls the URI. Keep the URI, raw image and authority document
out of reports. Publication makes no statement about authentication or display.
"""

from __future__ import annotations

import gzip
import hashlib
import re
import zlib
from io import BytesIO
from typing import TYPE_CHECKING

from qureddy.core.email import bimi_owner
from qureddy.scanners.email.bimi_https import fetch_svg, location
from qureddy.scanners.email.bimi_svg import MAX_SVG_BYTES, check_svg

if TYPE_CHECKING:
    from qureddy.core.dns import DNSRecord

_VERSION = re.compile(r"v[ \t]*=[ \t]*BIMI1[ \t]*(?:;|$)")
_TAG = re.compile(r"([A-Za-z][A-Za-z0-9_]*)[ \t]*=[ \t]*([\t -~]*)")
type LogoCheck = tuple[str, str, str | None]


def _locations(record: str) -> tuple[str, str]:
    tags: dict[str, str] = {}
    for field in record.rstrip(" \t").removesuffix(";").split(";"):
        tag = _TAG.fullmatch(field.strip(" \t"))
        if not tag or tag[1] in tags:
            raise ValueError("malformed or duplicate tag")
        tags[tag[1]] = tag[2]
    if "l" not in tags:
        raise ValueError("missing logo location")
    return _validate(tags["l"], tags.get("a", ""))


def _validate(logo: str, authority: str) -> tuple[str, str]:
    if authority:
        location(authority)
    if logo:
        filename = location(logo).path.rsplit("/", 1)[-1].lower()
        if "." in filename and not filename.endswith((".svg", ".svgz")):
            raise ValueError("unsupported image suffix")
    return logo, authority


def publication(host: str, records: tuple[DNSRecord, ...]) -> tuple[str, str, str | None] | None:
    """Omission in a saved snapshot is different from a negative DNS answer."""
    for row in records:
        if (row.name, row.rrtype) == (bimi_owner(host), "TXT"):
            if not row.usable_response:
                return "unassessed", "No usable DNS response for the default BIMI selector.", None
            return _assertion(row.values)
    return None


def _assertion(values: tuple[str, ...]) -> tuple[str, str, str | None]:
    """Only the first exact BIMI version tag can identify an assertion."""
    matches = [value for value in values if _VERSION.match(value)]
    if not matches:
        return "not_published", "No default BIMI assertion. Branding is optional.", None
    if len(matches) != 1:
        return "invalid", "Multiple default BIMI assertions.", None
    try:
        logo, authority = _locations(matches[0])
    except ValueError:
        return "invalid", "Invalid BIMI tag list, image format or HTTPS location.", None
    return _declaration(logo, authority)


def _declaration(logo: str, authority: str) -> tuple[str, str, str | None]:
    if not logo:
        if authority:
            return "evidence_only", "Only an authority document is advertised. Unverified.", None
        return "declined", "The domain explicitly declines to publish a BIMI logo.", None
    note = "Authority document advertised, unverified." if authority else "No authority document."
    return "published", f"Default BIMI logo advertised over HTTPS. {note}", logo


def _inspect(raw: bytes) -> tuple[str, str]:
    if raw.startswith(b"\x1f\x8b"):
        try:
            with gzip.GzipFile(fileobj=BytesIO(raw)) as stream:
                raw = stream.read(MAX_SVG_BYTES + 1)
        except EOFError, OSError, zlib.error:
            return "invalid", "Invalid compressed SVG."
    return check_svg(raw)


def collect_logo(host: str, records: tuple[DNSRecord, ...]) -> LogoCheck | None:
    """Live route only. Never resolve a URI supplied in a message or saved snapshot."""
    # A private test zone must not cause an outbound logo download.
    if host.endswith(".test"):
        return None
    assertion = publication(host, records)
    if not assertion or not assertion[2]:
        return None
    raw = fetch_svg(assertion[2])
    if raw is None:
        return "unassessed", "No usable bounded HTTPS image/svg+xml response.", None
    status, detail = _inspect(raw)
    return status, detail, hashlib.sha256(raw).hexdigest()
