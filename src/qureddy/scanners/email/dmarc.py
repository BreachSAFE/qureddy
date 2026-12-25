# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Saved TXT evidence -> DMARC discovery -> policy and reporting findings.

Author record -> p
Completed parent walk -> sp or np when author existence is known
Report URI -> per-tag owner walk -> separate aggregate and failure counts, no addresses
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Callable, Mapping
from functools import cache
from typing import cast
from urllib.parse import unquote

from pydantic import TypeAdapter, ValidationError

from qureddy.core.dns import MAX_DNS_NAME
from qureddy.core.email_dmarc import effective_request, inherited_policy, policy_tag
from qureddy.core.email_policy import Disposition, ReportAddress

type _TXT = Mapping[str, tuple[str, ...]]
type _Lookup = Callable[[str], tuple[str, ...] | None]
type _Organization = Callable[[str], str | None]
type _Tags = dict[str, str]
type _Finding = tuple[str, str, str]
type _Decision = tuple[Disposition | None, _Finding]

_DISPOSITIONS = ("none", "quarantine", "reject")
_VERSION = re.compile(r"[vV][ \t]*=[ \t]*DMARC1[ \t]*(?:;|$)")
_ADDRESS = TypeAdapter(ReportAddress)
_TAG = re.compile(r"([A-Za-z]+)[ \t]*=[ \t]*([ -~]+)")
_REGISTERED = frozenset({"v", "p", "sp", "np", "psd", "adkim", "aspf", "t", "rua", "ruf", "fo"})


def _tags(value: str) -> _Tags:
    tags: _Tags = {}
    for field in value.strip(" \t").removesuffix(";").split(";"):
        item = _TAG.fullmatch(field.strip(" \t"))
        if item is None:
            raise ValueError("DMARC tag syntax is invalid.")
        name, content = item[1].lower(), item[2]
        # RFC 9989 §4.8. Unknown extensions cannot affect a recognized policy.
        if name not in _REGISTERED:
            continue
        if name in tags:
            raise ValueError("DMARC record has a duplicate tag.")
        tags[name] = content if name in {"rua", "ruf"} else content.lower()
    return tags


def _tracked(txt: _TXT, owners: set[str]) -> _Lookup:
    """Record only the saved DNS names consulted for this decision, including misses."""

    def lookup(name: str) -> tuple[str, ...] | None:
        owners.add(name)
        return txt.get(name)

    return lookup


def _at(records: tuple[str, ...] | None) -> _Tags | None:
    """RFC 9989 §4.10. None means an incomplete capture. An empty mapping means no policy."""
    if records is None:
        return None
    matching = [v for v in records if _VERSION.match(v)]
    return _tags(matching[0]) if len(matching) == 1 else {}


def policy_owners(domain: str) -> tuple[str, ...]:
    """RFC 9989 §4.10. Retain the author name and at most seven ancestors."""
    labels = domain.split(".")
    return (domain, *(".".join(labels[-i:]) for i in range(min(7, len(labels) - 1), 0, -1)))


def policy_search_complete(owner: str, author: str, values: tuple[str, ...]) -> bool:
    """A direct policy or explicit public suffix boundary ends policy lookup."""
    try:
        tags = _at(values)
    except ValueError:
        return True  # The evaluator reports malformed policy without querying past it.
    return bool(tags and (owner == author or tags.get("psd") in {"n", "y"}))


def _walk(domain: str, lookup: _Lookup) -> tuple[str, str, _Tags] | None:
    """Return organizational domain, policy publisher and tags only for a complete walk."""
    labels = domain.split(".")
    found: dict[str, _Tags] = {}
    for owner in policy_owners(domain):
        tags = _at(lookup(f"_dmarc.{owner}"))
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


def _monitoring(tag: str, detail: str) -> _Decision:
    """Monitoring expresses no requested disposition. Receivers still set local policy."""
    title = f"DMARC policy · {tag} (monitoring only)"
    return "none", ("review", title, f"{detail} No quarantine or rejection requested.")


def _requested_action(key: str, tags: _Tags) -> _Decision:
    """RFC 9989 §4.7. Test mode has no effect on a policy of none."""
    if key not in tags:
        return _monitoring("implicit p=none", "The omitted p tag defaults to p=none.")
    policy = cast("Disposition", tags[key])  # _invalid_policy has checked p, sp and np.
    summary = f"Published {key}={policy}."
    if policy == "none":
        if tags.get("t") == "y":
            summary += " Test mode t=y has no effect."
        return _monitoring(f"{key}=none", summary)
    if tags.get("t") == "y":
        expected = effective_request(policy, testing=True)
        title = f"DMARC policy · {key}={policy} in test mode t=y"
        return expected, ("review", title, f"{summary} Test mode t=y requests {expected}.")
    return policy, ("observed", "DMARC policy", summary)


def _assessment(tags: _Tags, inherited: bool, exists: bool | None) -> _Decision:
    """RFC 9989 §4.10.1. Invalid policy plus a valid aggregate reporting URI implies none."""
    if _invalid_policy(tags):
        if any(_reports(tags, "rua")):
            return _monitoring(
                "effective p=none",
                "DMARC has an invalid policy and a reporting URI. Treat as p=none.",
            )
        return None, (
            "invalid",
            "DMARC policy",
            "DMARC has an invalid policy and no supported aggregate reporting URI.",
        )
    key = policy_tag(tags, inherited=inherited, exists=exists)
    if key is None:
        return None, (
            "unassessed",
            "DMARC policy",
            "Author existence unknown. Cannot choose np or existing-domain policy.",
        )
    return _requested_action(key, tags)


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


def _organization(domain: str, lookup: _Lookup) -> str | None:
    """A malformed reporting host policy cannot invalidate the publisher's DMARC."""
    try:
        result = _walk(domain, lookup)
    except ValueError:
        return None
    return result[0] if result else None


def _internal(host: str, publisher: str, organization: _Organization) -> bool | None:
    """A shared suffix alone cannot establish a reporting relationship."""
    if host == publisher:
        return True
    if publisher.rpartition(".")[2] != host.rpartition(".")[2]:
        return False
    origin = organization(publisher)
    destination = organization(host)
    if origin is None or destination is None:
        return None
    return origin == destination


def _destination(
    host: str | None, publisher: str, tag: str, lookup: _Lookup, organization: _Organization
) -> str:
    if not host:
        return "unsupported"
    internal = _internal(host, publisher, organization)
    if internal:
        return "internal"
    owner = f"{publisher}._report._dmarc.{host}"
    if len(owner) > MAX_DNS_NAME:
        return "unauthorized"
    records = lookup(owner)
    if records is None:
        return "unassessed"
    result = _approval(records, host, tag)
    if result == "unauthorized" and internal is None:
        return "unassessed"
    return result


def _report_finding(tag: str, tags: _Tags, publisher: str, lookup: _Lookup) -> _Finding:
    """Only same-suffix comparisons need an organization walk. Share it within this tag."""

    @cache
    def organization(domain: str) -> str | None:
        return _organization(domain, lookup)

    counts = Counter(
        _destination(host, publisher, tag, lookup, organization) for host in _reports(tags, tag)
    )
    status = next(
        (s for s in ("unauthorized", "unassessed", "unsupported") if counts[s]), "observed"
    )
    if status == "unsupported":
        status = "review"
    detail = ", ".join(f"{count} {kind}" for kind, count in sorted(counts.items()))
    label = "aggregate reporting" if tag == "rua" else "failure (forensic) reporting"
    return (
        f"email.dmarc.{tag}.{status}",
        f"DMARC {tag} {label} authorization",
        f"Report destinations include {detail}.",
    )


def _policy_source(domain: str, lookup: _Lookup) -> tuple[str, str, _Tags] | None:
    """An author record takes precedence even when the parent capture is incomplete."""
    direct = _at(lookup(f"_dmarc.{domain}"))
    return (domain, domain, direct) if direct else _walk(domain, lookup)


def _policy(domain: str, exists: bool | None, publisher: str, tags: _Tags) -> _Decision:
    request, (status, title, detail) = _assessment(
        tags, inherited_policy(domain, publisher), exists
    )
    adkim = "s" if tags.get("adkim") == "s" else "r"
    aspf = "s" if tags.get("aspf") == "s" else "r"
    return request, (
        f"email.dmarc.{status}",
        title,
        f"{publisher}. {detail} adkim={adkim}, aspf={aspf}.",
    )


def assess_dmarc(
    domain: str, txt: _TXT, exists: bool | None
) -> tuple[dict[str, frozenset[str]], tuple[_Finding, ...], Disposition | None]:
    """Preserve each decision's owners before redacting the TXT values."""
    searched: set[str] = set()
    try:
        selected = _policy_source(domain, _tracked(txt, searched))
    except ValueError as exc:
        return {}, (("email.dmarc.invalid", "DMARC policy", str(exc)),), None
    if not selected:
        missing = (
            "email.dmarc.unassessed",
            "DMARC policy",
            "DNS evidence for DMARC is incomplete.",
        )
        return {}, (missing,), None
    _, publisher, tags = selected
    if not tags:
        absent = ("email.dmarc.missing", "DMARC policy", "No usable DMARC policy in the DNS tree.")
        return {}, (absent,), None
    owners = {"email.dmarc": frozenset({f"_dmarc.{publisher}", domain})}
    request, primary = _policy(domain, exists, publisher, tags)
    findings = [primary]
    if primary[0] != "email.dmarc.invalid":
        for tag in ("rua", "ruf"):
            if tag in tags:
                consulted = searched.copy()
                findings.append(_report_finding(tag, tags, publisher, _tracked(txt, consulted)))
                owners[f"email.dmarc.{tag}"] = frozenset(consulted)
    return owners, tuple(findings), request
