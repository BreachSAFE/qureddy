# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""A configured mail zone → one authenticated RFC 8461 policy → redacted facts.

Only the operator can choose the loopback service. The TXT identifier never
selects a URL, port or path. This is a point-in-time check, not an MTA cache.
"""

from __future__ import annotations

import hashlib
import socket
import ssl
from contextlib import closing
from datetime import UTC, datetime
from http import HTTPStatus
from http.client import HTTPException, HTTPResponse, HTTPSConnection
from typing import TYPE_CHECKING
from urllib.request import parse_http_list

from qureddy.core.coverage import CoverageReceipt, CoverageState
from qureddy.core.dns import response_for
from qureddy.core.email_routes import mx_routes
from qureddy.core.email_sts import STSObservation
from qureddy.scanners.common.dns_local import mail_resolver
from qureddy.scanners.email.transport_policy import matches_sts_mx, sts_id, sts_policy_fields

if TYPE_CHECKING:
    from qureddy.core.dns import DNSRecord
    from qureddy.core.email_sts import STSResult
    from qureddy.core.models import Finding

_MAX_BYTES = 64 * 1024  # RFC 8461 §3.3
_TIMEOUT = 3


class _PolicyConnection(HTTPSConnection):
    """Verify the policy DNS-ID with system trust while routing only to loopback."""

    def connect(self) -> None:
        context = ssl.create_default_context()
        context.hostname_checks_common_name = False
        with socket.create_connection(("127.0.0.1", self.port), timeout=_TIMEOUT) as stream:
            self.sock = context.wrap_socket(stream, server_hostname=self.host)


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


def _body(response: HTTPResponse) -> bytes:
    """A partial HTTP response cannot establish a shorter valid policy."""
    if not _plain_text(response):
        raise ValueError("expected one text/plain policy media type")
    if response.headers.get("Content-Encoding", "identity").lower() != "identity":
        raise ValueError("unsupported policy encoding")
    lengths = response.headers.get_all("Content-Length", [])
    if lengths and (response.chunked or len(lengths) != 1 or not lengths[0].isdecimal()):
        raise ValueError("ambiguous policy length")
    raw = response.read(_MAX_BYTES + 1)
    if len(raw) > _MAX_BYTES or (lengths and len(raw) != int(lengths[0])):
        raise ValueError("invalid policy length")
    return raw


def _retrieve(domain: str, port: int) -> tuple[STSResult, bytes]:
    """RFC 8461 §3.3 requires an authenticated 200. Never follow redirects."""
    with closing(_PolicyConnection(f"mta-sts.{domain}", port, timeout=_TIMEOUT)) as conn:
        conn.request("GET", "/.well-known/mta-sts.txt", headers={"Connection": "close"})
        with conn.getresponse() as response:
            if HTTPStatus.MULTIPLE_CHOICES <= response.status < HTTPStatus.BAD_REQUEST:
                return "redirect", b""
            if response.status != HTTPStatus.OK:
                return "http", b""
            return "validated", _body(response)


def _verified(raw: bytes, domain: str, identifier: str, hosts: set[str] | None) -> STSObservation:
    """Retain the effective policy at capture without storing raw origins or MX names."""
    mode, lifetime, patterns = sts_policy_fields(raw.decode("utf-8"))
    match = None
    if hosts and mode != "none":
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


def _fetch(domain: str, port: int, identifier: str, hosts: set[str] | None) -> STSObservation:
    """Record a failed attempt without retaining raw policy bytes or transport diagnostics."""
    result: STSResult
    try:
        result, raw = _retrieve(domain, port)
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


def _policy_port(domain: str) -> int | None:
    """Use only an exact operator mapping. A parent zone cannot authorize a child."""
    local = mail_resolver(domain)
    return local.sts_port if local and local.zone == domain else None


def collect_sts(domain: str, records: tuple[DNSRecord, ...]) -> STSObservation | None:
    """Only an explicit zone, valid indicator and applicable route permit an attempt."""
    indicator = response_for(records, f"_mta-sts.{domain}", "TXT")
    if not indicator or not indicator.usable_response:
        return None
    port = _policy_port(domain)
    if port is None:
        return None
    try:
        identifier = sts_id(indicator.values)
        hosts = mx_routes(response_for(records, domain, "MX"))
    except ValueError:
        return None
    if not identifier or (hosts is not None and not hosts):
        return None
    return _fetch(domain, port, identifier, hosts)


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
