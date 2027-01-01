# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""One SMTP route selection for live lab resolution and imported policy assessment."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

from qureddy.core.dns import DNSRecord
from qureddy.core.dns_publication import SMTP_PREFIX
from qureddy.core.dns_tlsa import tlsa_metadata
from qureddy.core.target_models import HOSTNAME_PATTERN

if TYPE_CHECKING:
    from qureddy.core.dns import DNSObservation
    from qureddy.core.models import Evidence

_MX = re.compile(r"([0-9]{1,5})[ \t]+(\S+)")
_MAX_PREFERENCE = 65_535  # RFC 1035 §3.3.9, unsigned 16-bit MX preference.


def _mx_host(value: str) -> str | None:
    match = _MX.fullmatch(value.strip(" \t"))
    if not match or int(match[1]) > _MAX_PREFERENCE:
        raise ValueError("Malformed MX record.")
    if match[2] == ".":
        if int(match[1]) != 0:
            raise ValueError("RFC 7505 §3 requires preference zero for Null MX.")
        return None
    host = match[2].lower().removesuffix(".")
    if not HOSTNAME_PATTERN.fullmatch(host):
        raise ValueError("Malformed MX host.")
    return host


def _mx_hosts(values: tuple[str, ...]) -> set[str]:
    hosts = {_mx_host(value) for value in values}
    if None in hosts and len(hosts) != 1:
        raise ValueError("RFC 7505 §3 prohibits combining a Null MX with other mail exchangers.")
    return {host for host in hosts if host is not None}


def mx_routes(mx: DNSRecord | None) -> set[str] | None:
    """Reserve an empty set for explicit Null MX (RFC 7505 §3). None means unknown.

    Only confirmed NODATA permits an implicit MX (RFC 7672 §2.2.2).
    """
    if mx is None or not mx.usable_response or mx.status == "nxdomain":
        return None
    return {mx.name} if mx.status == "nodata" else _mx_hosts(mx.values)


def smtp_owners(hosts: set[str]) -> frozenset[str]:
    """Bind only the selected MX hosts to SMTP delivery over TCP port 25 (RFC 7672 §2.2.3)."""
    return frozenset(f"{SMTP_PREFIX}{host}" for host in hosts)


def _secure_mx(record: DNSObservation) -> bool:
    """A reported secure NODATA permits implicit MX. NXDOMAIN does not (RFC 7672 §2.2.2)."""
    return record.dnssec == "secure" and record.status in {"answer", "nodata"}


def smtp_tlsa_state(record: DNSRecord | DNSObservation | None) -> str:
    """Apply the same SMTP profile before and after redaction (RFC 7672 §2.2)."""
    if record is None or not record.usable_response:
        return "bogus" if record and record.dnssec == "bogus" else "unavailable"
    if record.dnssec != "secure":
        return record.dnssec
    if record.status != "answer":
        return "missing"
    return _association_state(record)


def _association_state(record: DNSRecord | DNSObservation) -> str:
    """One usable association suffices even when another value is malformed."""
    if isinstance(record, DNSRecord):
        digests, malformed = tlsa_metadata(record.values)
    else:
        digests, malformed = record.tlsa, record.tlsa_malformed
    if any(item.smtp_usable for item in digests):
        return "published"
    return "malformed" if malformed else "unsupported"


# Preserve definite adverse observations on any route. A negative TLSA
# response is conclusive for that owner only while another route is unresolved.
_DANE_PRIORITY = (
    ({"bogus", "malformed"}, "invalid"),
    ({"insecure", "unsupported"}, "review"),
    ({"indeterminate", "unavailable"}, "unassessed"),
    ({"missing"}, "missing"),
)


def dane_summary(states: set[str], *, mx_dnssec: str | None = None) -> str:
    """Apply route precedence, including the MX trust state for a complete assessment."""
    if mx_dnssec is not None:
        states = states | {mx_dnssec}
    for conditions, result in _DANE_PRIORITY:
        if states & conditions:
            return result
    return "observed" if states in ({"published"}, {"secure", "published"}) else "unassessed"


def _smtp_source(record: DNSObservation) -> str | None:
    """Classify each SMTP route independently before selecting the decisive source."""
    if record.rrtype != "TLSA" or not record.name.startswith(SMTP_PREFIX):
        return None
    return dane_summary({smtp_tlsa_state(record)})


def _route_questions(rows: list[Evidence]) -> tuple[list[Evidence], list[Evidence]]:
    """Split the MX decision from its supporting observations without dropping invalid rows."""
    mx, routes = [], []
    for row in rows:
        if row.dns and row.dns.rrtype == "MX":
            mx.append(row)
        else:
            routes.append(row)
    return mx, routes


def _decisive_tlsa(rows: list[Evidence], state: str) -> Evidence | None:
    """A missing route takes precedence over published routes, independent of MX order."""
    matches = {}
    for row in rows:
        if not row.dns:
            return None
        support = _smtp_source(row.dns)
        if support == state:
            # Prefer the broken trust chain to an unsupported association on a signed route.
            matches[row.dns.dnssec != "insecure", row.dns.name] = row
        elif state in {"observed", "missing"} and support != "observed":
            return None
    return matches[min(matches)] if matches else None


def _review_anchor(mx: Evidence, routes: list[Evidence]) -> Evidence | None:
    """An insecure MX selection takes precedence over every downstream TLSA result."""
    if mx.dns and mx.dns.dnssec == "insecure":
        return mx
    return _decisive_tlsa(routes, "review")


def _invalid_mx(record: DNSObservation, routes: list[Evidence]) -> bool:
    """A bogus or malformed MX stops route selection before any TLSA questions."""
    return record.dnssec == "bogus" or (not routes and record.status == "answer")


def dane_anchor(rows: list[Evidence], state: str) -> Evidence | None:
    """Select the DNS evidence that explains the shared score and export attribution."""
    mx, routes = _route_questions(rows)
    if len(mx) != 1 or not mx[0].dns:
        return None
    if state == "invalid":
        if _invalid_mx(mx[0].dns, routes):
            return mx[0]
        return _decisive_tlsa(routes, state)
    if state == "review":
        return _review_anchor(mx[0], routes)
    if state == "unassessed":
        # When a route was never queried, only the MX explains the gap.
        return _decisive_tlsa(routes, state) or mx[0]
    return _decisive_tlsa(routes, state) if _secure_mx(mx[0].dns) else None
