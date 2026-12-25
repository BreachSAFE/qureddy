# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Live DNS lookups for email domain scanning.

Fetches DMARC, SPF, MTA-STS, TLS-RPT, and MX records from DNS.
Used when scanning a bare domain without evidence files.

Usage:
    from qureddy.scanners.email.live import scan_domain_live

    receipt = scan_domain_live("gmail.com")
"""

from __future__ import annotations

import re
import secrets
from datetime import datetime, timezone
from typing import TYPE_CHECKING

from qureddy.core.dns import query_mx, query_txt
from qureddy.core.email import EmailReceipt, MailDelivery
from qureddy.core.email_policy import (
    Disposition,
    MailPolicy,
    MailRoute,
    ReportDestinations,
)

if TYPE_CHECKING:
    from collections.abc import Sequence

# DMARC tag patterns (RFC 7489)
_DMARC_TAG = re.compile(r";\s*")
_TAG_VALUE = re.compile(r"^(\w+)\s*=\s*(.*)$")


def _parse_dmarc(record: str) -> dict[str, str]:
    """Parse DMARC TXT record into tag-value dict."""
    tags = {}
    for part in _DMARC_TAG.split(record):
        part = part.strip()
        if not part:
            continue
        match = _TAG_VALUE.match(part)
        if match:
            tags[match.group(1).lower()] = match.group(2).strip()
    return tags


def _disposition(value: str | None) -> Disposition | None:
    """Convert DMARC p/sp tag to Disposition literal."""
    if value in ("none", "quarantine", "reject"):
        return value  # type: ignore[return-value]
    return None


def _alignment(value: str | None) -> str | None:
    """Convert DMARC adkim/aspf tag to alignment literal."""
    if value in ("s", "r"):
        return value
    return None


def _extract_dmarc_reports(record: str) -> tuple[str, ...]:
    """Extract rua/ruf addresses from DMARC record."""
    tags = _parse_dmarc(record)
    addresses = []
    for tag in ("rua", "ruf"):
        if tag in tags:
            # Split on comma, extract mailto: URIs
            for uri in tags[tag].split(","):
                uri = uri.strip()
                if uri.startswith("mailto:"):
                    addresses.append(uri[7:])  # Strip mailto:
                elif "@" in uri:
                    addresses.append(uri)
    return tuple(addresses)


def _extract_tls_reports(record: str) -> tuple[str, ...]:
    """Extract TLS-RPT rua addresses from record."""
    # TLS-RPT format: v=TLSRPTv1; rua=mailto:tls@example.com
    tags = _parse_dmarc(record)  # Same tag format
    addresses = []
    if "rua" in tags:
        for uri in tags["rua"].split(","):
            uri = uri.strip()
            addresses.append(uri)  # Keep mailto: prefix for TLS-RPT
    return tuple(addresses)


def _lookup_dmarc(domain: str) -> tuple[MailPolicy | None, tuple[str, ...]]:
    """Look up DMARC policy and report destinations."""
    record = query_txt(f"_dmarc.{domain}")
    if not record or not record.startswith("v=DMARC1"):
        return None, ()

    tags = _parse_dmarc(record)
    policy = _disposition(tags.get("p"))
    if policy is None:
        return None, ()

    return (
        MailPolicy(
            dmarc=policy,
            adkim=_alignment(tags.get("adkim")),
            aspf=_alignment(tags.get("aspf")),
            sp=_disposition(tags.get("sp")),
        ),
        _extract_dmarc_reports(record),
    )


def _lookup_spf(domain: str) -> str | None:
    """Look up SPF record."""
    record = query_txt(domain)
    if record and record.startswith("v=spf1"):
        return record
    # SPF might be one of multiple TXT records
    from qureddy.core.dns import query_txt_all

    for txt in query_txt_all(domain):
        if txt.startswith("v=spf1"):
            return txt
    return None


def _lookup_mta_sts(domain: str) -> str | None:
    """Look up MTA-STS policy ID from DNS."""
    record = query_txt(f"_mta-sts.{domain}")
    if not record or "v=STSv1" not in record:
        return None
    tags = _parse_dmarc(record)
    return tags.get("id")


def _lookup_tls_rpt(domain: str) -> tuple[str, ...]:
    """Look up TLS-RPT reporting endpoints."""
    record = query_txt(f"_smtp._tls.{domain}")
    if not record or "v=TLSRPTv1" not in record:
        return ()
    return _extract_tls_reports(record)


def _lookup_mx(domain: str) -> tuple[Sequence[str], bool]:
    """Look up MX records, return exchange hostnames and null MX flag.

    RFC 7505: A null MX record (priority 0, exchange ".") indicates
    the domain explicitly does not accept email.

    Returns:
        (hostnames, is_null_mx): List of MX hostnames and whether null MX was found
    """
    records = query_mx(domain)
    # Check for null MX (RFC 7505): preference 0 with exchange "." or ""
    for r in records:
        if r.preference == 0 and r.exchange in (".", ""):
            return ((), True)  # Null MX - domain rejects email
    return (tuple(r.exchange for r in records), False)


def scan_domain_live(domain: str) -> EmailReceipt:
    """Perform live DNS lookups and return an EmailReceipt.

    Looks up:
    - DMARC policy (_dmarc.domain)
    - SPF record (domain TXT)
    - MTA-STS policy ID (_mta-sts.domain)
    - TLS-RPT endpoints (_smtp._tls.domain)
    - MX records (domain MX)
    - NULL MX detection (RFC 7505)
    """
    run_id = secrets.token_hex(16)
    now = datetime.now(timezone.utc)

    # Look up policies
    dmarc_policy, dmarc_reports = _lookup_dmarc(domain)
    spf = _lookup_spf(domain)
    sts_id = _lookup_mta_sts(domain)
    tls_reports = _lookup_tls_rpt(domain)
    mx_hosts, is_null_mx = _lookup_mx(domain)

    # Build MailPolicy
    policy: MailPolicy | None = None
    if dmarc_policy or spf:
        policy = MailPolicy(
            dmarc=dmarc_policy.dmarc if dmarc_policy else None,
            adkim=dmarc_policy.adkim if dmarc_policy else None,
            aspf=dmarc_policy.aspf if dmarc_policy else None,
            sp=dmarc_policy.sp if dmarc_policy else None,
            spf=spf,
        )

    # Build ReportDestinations
    contacts: ReportDestinations | None = None
    if dmarc_reports or tls_reports:
        contacts = ReportDestinations(
            administrator=None,
            dmarc_reports=dmarc_reports,
            tls_reports=tls_reports,
        )

    # Build MailRoute for first MX
    # RFC 7505: Null MX means domain explicitly rejects email - no route possible
    route: MailRoute | None = None
    if mx_hosts and not is_null_mx:
        route = MailRoute(
            observed_at=now,
            recipient_domain=domain,
            mx=mx_hosts[0],
            sts_id=sts_id,
        )

    # Build MailDelivery context - need at least one of policy/contacts/route
    # For null MX domains, we create a minimal policy to indicate the rejection
    if not any((policy, contacts, route)):
        # No DNS records found or null MX - create minimal policy to indicate we checked
        policy = MailPolicy(dmarc=None, spf=None)

    # Can't create MailDelivery without at least one observation
    if not any((policy, contacts, route)):
        return EmailReceipt(local=None, postmaster=None)

    local = MailDelivery(
        run_id=run_id,
        author_domain=domain,
        dkim=None,
        policy=policy,
        contacts=contacts,
        route=route,
    )

    return EmailReceipt(local=local, postmaster=None)
