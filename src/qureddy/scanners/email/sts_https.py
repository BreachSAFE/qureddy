# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""A recipient mail domain → one authenticated RFC 8461 policy → redacted facts.

Only the operator can choose the loopback service. The TXT identifier never
selects a URL, port or path. This is a point-in-time check, not an MTA cache.
"""

from __future__ import annotations

import hashlib
import ssl
from contextlib import closing
from datetime import UTC, datetime
from http import HTTPStatus
from http.client import HTTPException, HTTPResponse
from typing import TYPE_CHECKING
from urllib.request import parse_http_list

from qureddy.core.coverage import CoverageReceipt, CoverageState
from qureddy.core.dns import response_for
from qureddy.core.email_routes import mx_routes
from qureddy.core.email_sts import STSObservation
from qureddy.scanners.common.dns_resolver import mail_resolver
from qureddy.scanners.common.transport_policy import matches_sts_mx, sts_id, sts_policy_fields
from qureddy.scanners.email.policy_https import PolicyHTTPSConnection

if TYPE_CHECKING:
    from qureddy.core.dns import DNSRecord
    from qureddy.core.email_sts import STSResult
    from qureddy.core.models import Finding

_MAX_BYTES = 64 * 1024  # RFC 8461 §3.3


def _plain_text(response: HTTPResponse) -> bool:
    """RFC 8461 §3.2. Require one explicit text/plain type and ignore its parameters."""
    values = response.headers.get_all("Content-Type", [])
    if len(values) != 1:
        return False
    value = values[0].strip(" \t")
    # Reject combined field values while allowing commas in quoted parameters.
    return (
        value.partition(";")[0].rstrip(" \t").lower() == "text/plain"
        and not value.endswith(",")
        and len(parse_http_list(value)) == 1
    )


def _content_length(response: HTTPResponse) -> int | None:
    """Treat conflicting message framing as a failed policy download."""
    lengths = response.headers.get_all("Content-Length", [])
    if not lengths:
        return None
    if response.chunked or len(lengths) != 1 or not lengths[0].isdecimal():
        raise ValueError("ambiguous policy length")
    return int(lengths[0])


def _body(response: HTTPResponse) -> bytes:
    """A partial HTTP response cannot establish a shorter valid policy."""
    if not _plain_text(response):
        raise ValueError("expected one text/plain policy media type")
    if response.headers.get("Content-Encoding", "identity").lower() != "identity":
        raise ValueError("unsupported policy encoding")
    expected = _content_length(response)
    raw = response.read(_MAX_BYTES + 1)
    if len(raw) > _MAX_BYTES or (expected is not None and len(raw) != expected):
        raise ValueError("invalid policy length")
    return raw


def _retrieve(domain: str, loopback_port: int | None) -> tuple[STSResult, bytes]:
    """RFC 8461 §3.3 requires an authenticated 200. Never follow redirects."""
    host = f"mta-sts.{domain}"
    with closing(PolicyHTTPSConnection(host, loopback_port=loopback_port)) as conn:
        conn.request("GET", "/.well-known/mta-sts.txt", headers={"Connection": "close"})
        with conn.getresponse() as response:
            if HTTPStatus.MULTIPLE_CHOICES <= response.status < HTTPStatus.BAD_REQUEST:
                return "redirect", b""
            if response.status != HTTPStatus.OK:
                return "http", b""
            return "validated", _body(response)


def _verified(raw: bytes, domain: str, identifier: str, hosts: set[str]) -> STSObservation:
    """Retain the effective policy at capture without storing raw origins or MX names."""
    mode, lifetime, patterns = sts_policy_fields(raw.decode("utf-8"))
    match = None
    if mode != "none":
        match = all(matches_sts_mx(host, patterns) for host in hosts)
    return STSObservation(
        domain=domain,
        policy_id=identifier,
        observed_at=datetime.now(UTC),
        result="validated",
        sha256=hashlib.sha256(raw).hexdigest(),
        mode=mode,
        max_age=lifetime,
        mx_match=match,
    )


def _fetch(
    domain: str, loopback_port: int | None, identifier: str, hosts: set[str]
) -> STSObservation:
    """Record a failed attempt without retaining raw policy bytes or transport diagnostics."""
    result: STSResult
    try:
        result, raw = _retrieve(domain, loopback_port)
        if result == "validated":
            return _verified(raw, domain, identifier, hosts)
    except ssl.SSLCertVerificationError:
        result = "certificate"
    except OSError, HTTPException:
        result = "unavailable"
    except ValueError:
        result = "invalid"
    return STSObservation(
        domain=domain, policy_id=identifier, observed_at=datetime.now(UTC), result=result
    )


def _indicator(domain: str, records: tuple[DNSRecord, ...]) -> str | None:
    """Only a usable TXT publication can initiate an HTTPS policy request."""
    row = response_for(records, f"_mta-sts.{domain}", "TXT")
    if not row or not row.usable_response:
        return None
    return sts_id(row.values)


def collect_sts(domain: str, records: tuple[DNSRecord, ...]) -> STSObservation | None:
    """Require the recipient's valid indicator and at least one applicable mail route."""
    try:
        identifier = _indicator(domain, records)
        hosts = mx_routes(response_for(records, domain, "MX"))
    except ValueError:
        return None
    if not identifier or not hosts:
        return None
    if not domain.endswith(".test"):
        return _fetch(domain, None, identifier, hosts)
    local = mail_resolver(domain)
    if local and local.zone == domain and local.sts_port is not None:
        return _fetch(domain, local.sts_port, identifier, hosts)
    return None


def sts_coverage(
    observation: STSObservation | None, findings: tuple[Finding, ...]
) -> CoverageReceipt | None:
    """Separate HTTPS retrieval from both the DNS indicator and any saved SMTP session."""
    finding = next((f for f in findings if f.rule_id == "email.mta_sts"), None)
    if finding is None:
        return None
    state = CoverageState.NOT_RUN
    reason = "No applicable HTTPS policy request"
    if observation:
        state = (
            CoverageState.COMPLETE if observation.result == "validated" else CoverageState.FAILED
        )
        reason = f"HTTPS policy retrieval · {observation.result}"
    elif finding.finding_type == "email.mta_sts.indicator":
        reason = "Indicator only. No HTTPS policy request made."
    return CoverageReceipt(
        collector="MTA-STS", scope="MTA-STS policy retrieval", state=state, reason=reason
    )
