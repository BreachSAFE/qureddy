# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Saved transport policy inputs -> publication and applicability summaries.

TLS-RPT TXT -> shared URI validation -> counts without private addresses
MTA-STS TXT + policy text + MX names -> syntax and name coverage only
MX names + reported DNSSEC and TLSA records -> DANE publication only
Null MX -> no inbound route for MTA-STS or SMTP DANE
"""

from __future__ import annotations

import re
from collections import Counter
from typing import TYPE_CHECKING, Literal

from pydantic import ValidationError

from qureddy.core.email_policy import MAX_STS_AGE_SECONDS, ReportDestinations
from qureddy.core.target_models import HOSTNAME_PATTERN

if TYPE_CHECKING:
    from qureddy.core.dns import DNSRecord

_MX = re.compile(r"([0-9]{1,5})[ \t]+(\S+)")
_NULL_MX: tuple[Literal["not_applicable"], str] = (
    "not_applicable",
    "Null MX (RFC 7505 §3). The domain declares it accepts no mail.",
)
_MAX_PREFERENCE = 65_535  # RFC 1035 §3.3.9, unsigned 16-bit MX preference.
_OCTET_MAX = 255  # RFC 6698 §2.1, each TLSA field preceding the association is one octet.
_TLSA = re.compile(
    r"([0-9]{1,3})[ \t]+([0-9]{1,3})[ \t]+([0-9]{1,3})[ \t]+([A-Fa-f0-9][A-Fa-f0-9 \t]*)"
)
_EXTENSION_NAME = r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,31}"
_EXTENSION = re.compile(_EXTENSION_NAME + r"=[\x21-\x3a\x3c\x3e-\x7e]+")


def _fields(values: tuple[str, ...], version: str) -> tuple[str, ...]:
    """RFC 8460 §3 and RFC 8461 §3.1 both require a single matching RR."""
    records = [v for v in values if v.partition(";")[0].rstrip(" \t") == version]
    if not records:
        return ()
    if len(records) != 1:
        raise ValueError("Multiple matching transport policy TXT records.")
    return _txt_fields(records[0])


def _txt_fields(record: str) -> tuple[str, ...]:
    """Strip RFC transport TXT delimiters only after selecting a single record."""
    fields = record.rstrip(" \t").removesuffix(";").split(";")[1:]
    if not fields:
        raise ValueError("Missing required fields in the transport policy TXT record.")
    return tuple(field.strip(" \t") for field in fields)


def _report_uris(fields: tuple[str, ...]) -> tuple[str, ...]:
    uris: list[str] = []
    for field in fields:
        if field.startswith("rua="):
            uris.extend(field[4:].split(","))
        elif not _EXTENSION.fullmatch(field):
            raise ValueError("Invalid TLS-RPT extension.")
    if not uris:
        raise ValueError("Missing TLS-RPT rua destination.")
    return tuple(uris)


def _report_counts(fields: tuple[str, ...]) -> tuple[int, int]:
    uris = _report_uris(fields)
    try:
        destinations = ReportDestinations(administrator=None, dmarc_reports=(), tls_reports=uris)
    except ValidationError as exc:
        raise ValueError("Invalid or unsupported TLS-RPT reporting URI.") from exc
    addresses = sum(uri.startswith("mailto:") for uri in destinations.tls_reports)
    return addresses, len(destinations.tls_reports) - addresses


def assess_tls_rpt(values: tuple[str, ...] | None) -> tuple[str, str]:
    """Interpret supported reporting destinations without implying successful delivery."""
    if values is None:
        return "unassessed", "No usable TXT response for TLS-RPT."
    try:
        fields = _fields(values, "v=TLSRPTv1")
        if not fields:
            return "missing", "No TLS-RPT record in the TXT response."
        mail, https = _report_counts(fields)
    except ValueError as exc:
        return "invalid", str(exc)
    return (
        "observed",
        f"TLS-RPT lists {mail} mailboxes and {https} HTTPS origins. Delivery unverified.",
    )


def _indicator(values: tuple[str, ...]) -> bool:
    fields = _fields(values, "v=STSv1")
    if not fields:
        return False
    if any(not _EXTENSION.fullmatch(field) for field in fields):
        raise ValueError("Invalid MTA-STS TXT field.")
    first_id = next((field for field in fields if field.startswith("id=")), "")
    if not re.fullmatch(r"id=[a-zA-Z0-9]{1,32}", first_id):
        raise ValueError("Missing or invalid MTA-STS policy identifier.")
    return True


def _policy_line(line: str) -> tuple[str, str]:
    key, _, value = line.partition(":")
    value = value.strip(" \t")
    if not re.fullmatch(_EXTENSION_NAME, key) or not value or not value.isprintable():
        raise ValueError("Malformed MTA-STS policy field.")
    return key, value


def _policy_fields(text: str) -> tuple[dict[str, str], set[str]]:
    fields: dict[str, str] = {}
    patterns: set[str] = set()
    for line in text.replace("\r\n", "\n").removesuffix("\n").split("\n"):
        key, value = _policy_line(line)
        if key == "mx":
            if not HOSTNAME_PATTERN.fullmatch(value.removeprefix("*.")):
                raise ValueError("Invalid MTA-STS MX pattern.")
            patterns.add(value.lower())
        else:
            # RFC 8461 §3.2. Only mx is repeatable. The first other field wins.
            fields.setdefault(key, value)
    return fields, patterns


def _max_age(value: str) -> int:
    """RFC 8461 §3.2 permits a zero cache lifetime."""
    if not re.fullmatch(r"[0-9]{1,10}", value) or int(value) > MAX_STS_AGE_SECONDS:
        raise ValueError("Missing or invalid MTA-STS max_age.")
    return int(value)


def _policy(text: str) -> tuple[str, int, set[str]]:
    fields, patterns = _policy_fields(text)
    if fields.get("version") != "STSv1":
        raise ValueError("Missing or invalid MTA-STS policy version.")
    mode = fields.get("mode", "")
    if mode not in {"enforce", "testing", "none"}:
        raise ValueError("Missing or invalid MTA-STS policy mode.")
    if not patterns and mode != "none":
        raise ValueError("MTA-STS policy requires at least one MX pattern.")
    return mode, _max_age(fields.get("max_age", "")), patterns


def _mx_host(value: str) -> str | None:
    match = _MX.fullmatch(value.strip(" \t"))
    if not match or int(match[1]) > _MAX_PREFERENCE:
        raise ValueError("Malformed saved MX record.")
    if match[2] == ".":
        if int(match[1]) != 0:
            raise ValueError("RFC 7505 §3 requires preference zero for Null MX.")
        return None
    host = match[2].lower().removesuffix(".")
    if not HOSTNAME_PATTERN.fullmatch(host):
        raise ValueError("Malformed saved MX host.")
    return host


def _mx_hosts(values: tuple[str, ...]) -> set[str]:
    hosts = {_mx_host(value) for value in values}
    if None in hosts and len(hosts) != 1:
        raise ValueError("RFC 7505 §3 prohibits combining a Null MX with other mail exchangers.")
    return {host for host in hosts if host is not None}


def _matches(host: str, patterns: set[str]) -> bool:
    """RFC 8461 §4.1. A wildcard replaces exactly one complete leftmost label."""
    return host in patterns or f"*.{host.partition('.')[2]}" in patterns


type _STSState = Literal[
    "not_applicable",
    "unassessed",
    "missing",
    "invalid",
    "indicator",
    "none",
    "testing",
    "zero_lifetime",
    "mx_unknown",
    "mismatch",
    "unverified",
]
_STS_LIMITS = "HTTPS provenance and freshness unverified. Delivery unassessed."


def _applicability(text: str, hosts: set[str] | None) -> tuple[_STSState, str]:
    """RFC 8461 §§3.2, 3.3, 4.1. Matching a saved document cannot prove an HTTPS fetch."""
    mode, lifetime, patterns = _policy(text)
    summary = f"MTA-STS indicator present. Saved mode={mode}, max_age={lifetime}s. {_STS_LIMITS}"
    if mode == "none":
        return "none", f"{summary} No MX restrictions."
    detail = f"{summary} MX applicability unassessed."
    if hosts:
        matches = sum(_matches(host, patterns) for host in hosts)
        detail = f"{summary} {matches}/{len(hosts)} saved MX names match."
        if matches != len(hosts):
            return "mismatch", detail
    return _saved_state(mode, lifetime, has_mx=bool(hosts)), detail


def _saved_state(mode: str, lifetime: int, *, has_mx: bool) -> _STSState:
    """Describe the remaining saved modes after excluding none and mismatched routes."""
    if mode == "testing":
        return "testing"
    if not lifetime:
        return "zero_lifetime"
    return "unverified" if has_mx else "mx_unknown"


def assess_mta_sts(
    values: tuple[str, ...] | None, policy: str | None, mx: DNSRecord | None
) -> tuple[_STSState, str]:
    """Separate the DNS indicator from saved policy content and SMTP enforcement."""
    try:
        hosts = _routes(mx)
        if hosts is not None and not hosts:
            return _NULL_MX
        if values is None:
            return "unassessed", "No usable TXT response for MTA-STS."
        if not _indicator(values):
            return "missing", "No MTA-STS indicator in the TXT response."
        if policy is None:
            return "indicator", f"MTA-STS indicator present. No saved policy content. {_STS_LIMITS}"
        return _applicability(policy, hosts)
    except ValueError as exc:
        return "invalid", str(exc)


def _routes(mx: DNSRecord | None) -> set[str] | None:
    """Reserve an empty set for explicit Null MX (RFC 7505 §3). None means unknown.

    Only confirmed NODATA permits an implicit MX (RFC 7672 §2.2.2).
    """
    if mx is None or not mx.usable_response or mx.status == "nxdomain":
        return None
    return {mx.name} if mx.status == "nodata" else _mx_hosts(mx.values)


def _association(value: str) -> str:
    """RFC 6698 §2.2. Inspect TLSA field shape, leaving certificate validation separate."""
    match = _TLSA.fullmatch(value.strip(" \t"))
    if not match:
        return "malformed"
    usage, selector, matching = map(int, match.group(1, 2, 3))
    if max(usage, selector, matching) > _OCTET_MAX:
        return "malformed"
    digest = "".join(match[4].split())
    length = {1: 64, 2: 128}.get(matching)
    if len(digest) % 2 or (length and len(digest) != length):
        return "malformed"
    # RFC 7672 §3.1.3. This profile only summarizes DANE-TA/EE digest associations.
    if usage not in {2, 3} or selector not in {0, 1} or not length:
        return "unsupported"
    return "published"


def _tlsa_state(record: DNSRecord | None) -> str:
    if not record or record.status == "error":
        return "unavailable"
    if record.dnssec != "secure":
        return record.dnssec
    return _secure_associations(record.values)


def _secure_associations(values: tuple[str, ...]) -> str:
    """RFC 7672 §2.2. A supported association takes precedence over unknown ones."""
    if not values:
        return "missing"
    states = {_association(value) for value in values}
    if "published" in states:
        return "published"
    return "malformed" if "malformed" in states else "unsupported"


# Preserve definite adverse observations on any route. A negative TLSA
# response is conclusive for that owner only while another route is unresolved.
_DANE_PRIORITY = (
    ({"bogus", "malformed"}, "invalid"),
    ({"insecure", "unsupported"}, "review"),
    ({"indeterminate", "unavailable"}, "unassessed"),
    ({"missing"}, "missing"),
)


def _summary(states: set[str]) -> str:
    """Require an authenticated MX set and affirmative associations for publication."""
    for conditions, result in _DANE_PRIORITY:
        if states & conditions:
            return result
    return "observed" if states == {"secure", "published"} else "unassessed"


def _smtp_owners(hosts: set[str]) -> frozenset[str]:
    """Bind only the selected MX hosts to SMTP delivery over TCP port 25 (RFC 7672 §2.2.3)."""
    return frozenset(f"_25._tcp.{host}" for host in hosts)


def _response_label(record: DNSRecord | None) -> str:
    """An unavailable question, failed lookup and negative answer are distinct."""
    if record is None:
        return "not supplied"
    return "lookup error" if record.status == "error" else record.status


def _counts(states: Counter[str]) -> str:
    """Count once per SMTP route, in stable order across captures."""
    return ", ".join(f"{count} {state}" for state, count in sorted(states.items()))


def _dane_report(
    owners: frozenset[str], records: tuple[DNSRecord, ...], mx_dnssec: str
) -> tuple[str, str]:
    tlsa = {row.name: row for row in records if row.rrtype == "TLSA"}
    routes = [tlsa.get(owner) for owner in owners]
    responses = Counter(_response_label(record) for record in routes)
    counts = Counter(_tlsa_state(record) for record in routes)
    return (
        _summary(set(counts) | {mx_dnssec}),
        f"{counts['published']}/{len(owners)} routes with reported secure SMTP TLSA digests. "
        f"MX DNSSEC {mx_dnssec}. TLSA responses: {_counts(responses)}. "
        f"Association assessment: {_counts(counts)}. Peer certificate match unverified.",
    )


def assess_dane(
    mx: DNSRecord | None, records: tuple[DNSRecord, ...]
) -> tuple[str, str, frozenset[str]]:
    """RFC 7672 §2.2. Return the same SMTP owners for evaluation and finding references."""
    if mx is None:
        return "unassessed", "No saved MX observation for DANE.", frozenset()
    if mx.dnssec == "bogus":
        return "invalid", "MX DNSSEC reported bogus. DANE applicability unknown.", frozenset()
    try:
        hosts = _routes(mx)
    except ValueError as exc:
        return "invalid", str(exc), frozenset()
    if hosts is None:
        return "unassessed", "No applicable saved SMTP route for DANE.", frozenset()
    if not hosts:
        return *_NULL_MX, frozenset()
    owners = _smtp_owners(hosts)
    return *_dane_report(owners, records, mx.dnssec), owners
