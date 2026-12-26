# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Translate exact mail-domain questions before DNSRecord drops raw RDATA."""

from __future__ import annotations

from typing import TYPE_CHECKING

from qureddy.core.dns import dmarc_owner, transport_owners
from qureddy.core.dns_publication import DNSPublication, route_digest
from qureddy.core.email_routes import mx_routes, smtp_owners
from qureddy.scanners.common.dmarc import direct_dmarc
from qureddy.scanners.common.spf import assess_spf
from qureddy.scanners.common.transport_policy import assess_mta_sts, assess_tls_rpt

if TYPE_CHECKING:
    from qureddy.core.dns import DNSRecord


def _selection(record: DNSRecord) -> DNSPublication | None:
    try:
        hosts = mx_routes(record)
    except ValueError:
        return DNSPublication(control="mx", state="invalid")
    if hosts is None:
        return None
    if not hosts:
        return DNSPublication(control="mx", state="null_mx")
    digests = tuple(sorted(route_digest(owner) for owner in smtp_owners(hosts)))
    return DNSPublication(control="mx", state="routes", route_digests=digests)


def publication(domain: str, record: DNSRecord) -> DNSPublication | None:
    """Do not evaluate unrelated TXT records, errors or bogus answers as policy."""
    if not record.usable_response:
        return None
    if record.rrtype == "MX" and record.name == domain:
        return _selection(record)
    return _txt(domain, record) if record.rrtype == "TXT" else None


def _txt(domain: str, record: DNSRecord) -> DNSPublication | None:
    sts, rpt = transport_owners(domain)
    values = record.values
    if record.name == domain:
        return DNSPublication(control="spf", state=assess_spf(values)[0])
    if record.name == dmarc_owner(domain):
        return DNSPublication(control="dmarc", state=direct_dmarc(values))
    if record.name == sts:
        return DNSPublication(control="mta_sts", state=assess_mta_sts(values, None, None)[0])
    if record.name == rpt:
        return DNSPublication(control="tls_rpt", state=assess_tls_rpt(values)[0])
    return None
