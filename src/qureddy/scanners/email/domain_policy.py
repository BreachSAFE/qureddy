# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Saved DNS record sets -> usable answers -> email policy findings.

Omitted, errored and bogus observations cannot prove absence. Negative answers
can. No policy here supplies a delivery outcome, signature verdict or PQ points.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import TYPE_CHECKING

from qureddy.core.email import bimi_owner
from qureddy.scanners.email.bimi import publication
from qureddy.scanners.email.dmarc import assess_dmarc
from qureddy.scanners.email.spf import assess_spf
from qureddy.scanners.email.transport_policy import assess_dane, assess_mta_sts, assess_tls_rpt

if TYPE_CHECKING:
    from qureddy.core.dns import DNSRecord


def _exists(records: tuple[DNSRecord, ...], domain: str) -> bool | None:
    """RFC 9989 §3.2.13. Only the author name can establish its own non-existence."""
    states = {row.status != "nxdomain" for row in records if row.name == domain}
    return next(iter(states)) if len(states) == 1 else None


def _usable(records: tuple[DNSRecord, ...]) -> tuple[DNSRecord, ...]:
    """A bogus DNSSEC response is unusable even when its status says answer."""
    return tuple(row for row in records if row.status != "error" and row.dnssec != "bogus")


def has_policy_answer(domain: str, records: tuple[DNSRecord, ...]) -> bool:
    """An optional branding answer cannot establish that mail policy was reachable."""
    return any(row.name != bimi_owner(domain) for row in _usable(records))


def assess_domain(
    domain: str, records: tuple[DNSRecord, ...], sts_policy: str | None = None
) -> Iterator[tuple[str, str, str]]:
    """Interpret one saved capture. Return stable finding type, title and sanitized explanation."""
    name = domain.lower().removesuffix(".")
    usable = _usable(records)
    txt = {row.name: row.values for row in usable if row.rrtype == "TXT"}
    mx = next((row for row in records if (row.name, row.rrtype) == (name, "MX")), None)
    status, detail = assess_spf(txt.get(name))
    yield f"email.spf.{status}", "SPF sender policy", detail
    yield from assess_dmarc(name, txt, _exists(usable, name))
    status, detail = assess_mta_sts(txt.get(f"_mta-sts.{name}"), sts_policy, mx)
    yield f"email.mta_sts.{status}", "MTA-STS transport policy", detail
    status, detail = assess_dane(mx, records)
    yield f"email.dane.{status}", "SMTP DANE publication", detail
    status, detail = assess_tls_rpt(txt.get(f"_smtp._tls.{name}"))
    yield f"email.tls_rpt.{status}", "SMTP TLS reporting", detail
    if brand := publication(name, records):
        status, detail, _ = brand
        yield f"email.bimi.{status}", "BIMI brand indicator", detail
