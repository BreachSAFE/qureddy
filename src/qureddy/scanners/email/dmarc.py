# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Saved TXT evidence -> DMARC discovery -> policy and reporting findings.

Author record -> p
Completed parent walk -> sp or np when author existence is known
Report URI -> saved authorization -> aggregate counts, no addresses
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterator, Mapping
from urllib.parse import unquote

from pydantic import TypeAdapter, ValidationError

from qureddy.core.email_policy import ReportAddress

type _TXT = Mapping[str, tuple[str, ...]]
type _Tags = dict[str, str]
type _Finding = tuple[str, str, str]

_DISPOSITIONS = ("none", "quarantine", "reject")
_VERSION = re.compile(r"[vV][ \t]*=[ \t]*DMARC1[ \t]*(?:;|$)")
_ADDRESS = TypeAdapter(ReportAddress)
_MAX_NAME = 253


def _tags(value: str) -> _Tags:
    tags: _Tags = {}
    for field in value.strip(" \t").removesuffix(";").split(";"):
        name, equal, content = field.strip(" \t").partition("=")
        name = name.rstrip(" \t").lower()
        content = content.lstrip(" \t")
        if not equal or not re.fullmatch("[a-z]+", name) or not re.fullmatch("[ -~]+", content):
            raise ValueError("DMARC tag syntax is invalid.")
        if name in tags:
            raise ValueError("DMARC record has a duplicate tag.")
        tags[name] = content if name in {"rua", "ruf"} else content.lower()
    return tags


def _at(owner: str, txt: _TXT) -> _Tags | None:
    """RFC 9989 §4.10. None means an incomplete capture. An empty mapping means no policy."""
    records = txt.get(f"_dmarc.{owner}")
    if records is None:
        return None
    matching = [v for v in records if _VERSION.match(v)]
    return _tags(matching[0]) if len(matching) == 1 else {}


def _walk(domain: str, txt: _TXT) -> tuple[str, str, _Tags] | None:
    """Return organizational domain, policy publisher and tags only for a complete walk."""
    labels = domain.split(".")
    # RFC 9989 §4.10. Retain the full author name and the last seven ancestors.
    owners = (domain, *(".".join(labels[-i:]) for i in range(min(7, len(labels) - 1), 0, -1)))
    found: dict[str, _Tags] = {}
    for owner in owners:
        tags = _at(owner, txt)
        if tags is None:
            return None
        if not tags:
            continue
        found[owner] = tags
        if tags.get("psd") == "n":
            return owner, owner, tags
        if tags.get("psd") == "y" and owner != domain:
            organization = ".".join(labels[-len(owner.split(".")) - 1 :])
            publisher = organization if organization in found else owner
            return organization, publisher, found[publisher]
    publisher = next(reversed(found), domain)
    return publisher, publisher, found.get(publisher, {})


def _mail_host(uri: str) -> str | None:
    """Restrict evaluation to supported mailto reports, ignoring obsolete size hints."""
    address = re.sub(r"![0-9]+[kmgt]?$", "", uri.strip(" \t"), flags=re.IGNORECASE)
    if not address.lower().startswith("mailto:"):
        return None
    try:
        return unquote(_ADDRESS.validate_python(address)).rpartition("@")[2].lower()
    except ValidationError:
        return None


def _reports(tags: _Tags, tag: str) -> tuple[str | None, ...]:
    return tuple(_mail_host(uri) for uri in tags[tag].split(",")) if tag in tags else ()


def _invalid_policy(tags: _Tags) -> bool:
    return any(tags.get(key, "none") not in _DISPOSITIONS for key in ("p", "sp", "np"))


def _assessment(tags: _Tags, inherited: bool, exists: bool | None) -> tuple[str, str]:
    """RFC 9989 §§4.7, 4.10.1. A policy test request lowers the expected handling level."""
    if _invalid_policy(tags):
        if any(_reports(tags, "rua")):
            return "review", "DMARC has an invalid policy and a reporting URI. Treat as p=none."
        return "invalid", "DMARC has an invalid policy and no supported aggregate reporting URI."
    key = "sp" if inherited and "sp" in tags else "p"
    if inherited and "np" in tags:
        if exists is None and tags["np"] != tags.get(key, "none"):
            return (
                "unassessed",
                "Author existence unknown. Cannot choose np or existing-domain policy.",
            )
        if exists is False:
            key = "np"
    policy = tags.get(key, "none")
    summary = f"Published {key}={policy}."
    if tags.get("t") == "y" and policy != "none":
        expected = _DISPOSITIONS[_DISPOSITIONS.index(policy) - 1]
        return "review", f"{summary} Test mode t=y requests {expected}."
    return ("review" if policy == "none" else "observed"), summary


def _approval(records: tuple[str, ...], host: str, tag: str) -> str:
    """RFC 9990 §4 and RFC 9991 §5. An override cannot change the destination host."""
    valid = False
    for record in records:
        if not _VERSION.match(record):
            continue
        try:
            overrides = _reports(_tags(record), tag)
        except ValueError:
            # The authorization procedure discards malformed records individually.
            continue
        if any(override != host for override in overrides):
            return "unauthorized"
        valid = True
    return "authorized" if valid else "unauthorized"


def _destination(host: str | None, publisher: str, tag: str, txt: _TXT) -> str:
    if not host:
        return "unsupported"
    if host == publisher:
        return "internal"
    try:
        origin, destination = _walk(publisher, txt), _walk(host, txt)
    except ValueError:
        # A malformed reporting host policy cannot invalidate the publisher's DMARC.
        origin, destination = None, None
    if origin and destination and origin[0] == destination[0]:
        return "internal"
    owner = f"{publisher}._report._dmarc.{host}"
    if len(owner) > _MAX_NAME:
        return "unauthorized"
    result = _approval(txt[owner], host, tag) if owner in txt else "unassessed"
    # Shared suffixes alone cannot establish a shared organizational domain.
    if (
        result == "unauthorized"
        and not (origin and destination)
        and publisher.rpartition(".")[2] == host.rpartition(".")[2]
    ):
        return "unassessed"
    return result


def _report_finding(tag: str, tags: _Tags, publisher: str, txt: _TXT) -> _Finding:
    counts = Counter(_destination(host, publisher, tag, txt) for host in _reports(tags, tag))
    status = next(
        (s for s in ("unauthorized", "unassessed", "unsupported") if counts[s]), "observed"
    )
    if status == "unsupported":
        status = "review"
    detail = ", ".join(f"{count} {kind}" for kind, count in sorted(counts.items()))
    return (
        f"email.dmarc.{tag}.{status}",
        f"DMARC {tag} authorization",
        f"Report destinations include {detail}.",
    )


def _policy(domain: str, txt: _TXT, exists: bool | None) -> Iterator[_Finding]:
    direct = _at(domain, txt)
    selected = (domain, domain, direct) if direct else _walk(domain, txt)
    if not selected:
        yield (
            "email.dmarc.unassessed",
            "DMARC policy",
            "Saved DNS evidence for DMARC is incomplete.",
        )
        return
    _, publisher, tags = selected
    if not tags:
        yield "email.dmarc.missing", "DMARC policy", "No usable DMARC policy in the saved DNS tree."
        return
    status, detail = _assessment(tags, publisher != domain, exists)
    adkim = "s" if tags.get("adkim") == "s" else "r"
    aspf = "s" if tags.get("aspf") == "s" else "r"
    yield (
        f"email.dmarc.{status}",
        "DMARC policy",
        f"{publisher}. {detail} adkim={adkim}, aspf={aspf}.",
    )
    if status != "invalid":
        for tag in ("rua", "ruf"):
            if tag in tags:
                yield _report_finding(tag, tags, publisher, txt)


def assess_dmarc(domain: str, txt: _TXT, exists: bool | None) -> Iterator[_Finding]:
    """Assess policy publication and requested reporting paths independently of receiver verdicts."""
    try:
        yield from _policy(domain, txt, exists)
    except ValueError as exc:
        yield "email.dmarc.invalid", "DMARC policy", str(exc)
