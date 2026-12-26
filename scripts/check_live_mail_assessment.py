# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Keep the publisher grade separate from one recorded SMTP connection (#1665).

Run in check-live-mail-trust.sh with the mapped SMTP port as the sole argument.
    Local DNS + EHLO only → primary policy score, ungraded transport
    Same DNS + verified STARTTLS → primary transport score, separate policy
    Each receipt → JSON replay → finding metadata and Prisma CSV
"""

from __future__ import annotations

import csv
import io
import socket
import ssl
import sys
from datetime import UTC, datetime
from ipaddress import ip_address
from pathlib import Path
from smtplib import SMTP
from tempfile import TemporaryDirectory
from typing import TYPE_CHECKING
from uuid import uuid4

from pydantic import ValidationError

from qureddy.core.dns import response_for
from qureddy.core.email import EmailReceipt, MailDelivery
from qureddy.core.email_policy import MailSession
from qureddy.core.email_routes import mx_routes
from qureddy.core.email_score import EmailScore
from qureddy.core.models import ScanResult
from qureddy.output.csv_prisma import render_prisma_csv
from qureddy.scanners.common.dns_resolver import mail_resolver
from qureddy.scanners.email.detect import smtp_target
from qureddy.scanners.email.publisher import policy_records
from qureddy.scanners.email.report import import_email
from qureddy.scanners.email.submission import _greet, _session

if TYPE_CHECKING:
    from qureddy.core.dns import DNSRecord
    from qureddy.core.models import Finding, ScanTarget

_DOMAIN = "qureddy.test"
_RULE = "email.smtp.session"


class _LabSMTP(SMTP):
    """Retain the lab certificate name for STARTTLS while dialing only loopback."""

    def _get_socket(self, host: str, port: int, timeout: float) -> socket.socket:
        if host != _DOMAIN:
            raise SystemExit("Expected the local mail lab.")
        return socket.create_connection(("127.0.0.1", port), timeout=timeout)


def _observe(target: ScanTarget, *, upgrade: bool) -> MailSession:
    """Capture the advertised extension or the actual negotiation, without sending mail."""
    with _LabSMTP(target.host, target.port, local_hostname="localhost", timeout=8) as client:
        _greet(client)
        if not client.sock or not client.has_extn("starttls"):
            raise SystemExit("Expected the lab's SMTP STARTTLS offer.")
        if upgrade:
            context = ssl.create_default_context()
            context.hostname_checks_common_name = False
            client.starttls(context=context)
            _greet(client)
            return _session(target, client)
        source, peer = client.sock.getsockname(), client.sock.getpeername()
        return MailSession(
            utc=datetime.now(UTC),
            client_ip=ip_address(source[0]),
            client_port=source[1],
            receiver_ip=ip_address(peer[0]),
            receiver_port=peer[1],
            receiver_host=target.host,
            starttls_advertised=True,
            outcome="unknown",
        )


def _replay(records: tuple[DNSRecord, ...], session: MailSession) -> ScanResult:
    """Exercise the single-delivery path where SMTP and DNS share a domain asset."""
    local = MailDelivery.model_validate(
        {"author_domain": _DOMAIN, "run_id": uuid4().hex, "transport": session}
    )
    capture = EmailReceipt(domain=_DOMAIN, local=local, dns=records)
    with TemporaryDirectory() as directory:
        path = Path(directory) / "mail.json"
        path.write_text(capture.model_dump_json(exclude_unset=True))
        report = import_email(None, path)
    return ScanResult.model_validate_json(report.model_dump_json())


def _check_exports(scan: ScanResult, finding: Finding, score: EmailScore) -> str:
    """Require the same SMTP scope and limitation in both flat projections."""
    metadata = scan.quscore_metadata_for(finding)
    stream = io.StringIO()
    render_prisma_csv(scan, stream)
    (row,) = (r for r in csv.DictReader(io.StringIO(stream.getvalue())) if r["rule_id"] == _RULE)
    if (
        metadata["quscore_scope"] != "transport"
        or "quscore_scope:transport" not in row["Description"]
    ):
        raise SystemExit("SMTP export borrowed the publisher scope.")
    if metadata.get("quscore") != score.score or row["quscore_score"] != str(
        metadata.get("quscore", "")
    ):
        raise SystemExit("Exported SMTP points differ from the connection evidence.")
    if score.score is None and ("quscore_rating" in metadata or row["quscore_rating"]):
        raise SystemExit("The unknown SMTP session acquired a letter grade.")
    reason = row["quscore_reason"]
    if (
        metadata["quscore_reason"] != reason
        or "DNS policy assessed separately." not in reason
        or "No domain grade." in reason
    ):
        raise SystemExit(f"Incorrect SMTP limitation for {score.transport}: {reason}")
    return reason


def _check_replay(scan: ScanResult, score: EmailScore) -> None:
    """A standalone SMTP explanation would contradict the separate DNS result."""
    data = scan.model_dump(mode="json")
    data["summary"]["quscore_reason"] = score.limitation
    try:
        ScanResult.model_validate(data)
    except ValidationError as exc:
        if "email assessment scope differs" not in str(exc):
            raise
    else:
        raise SystemExit("Replay accepted a stale transport-only explanation.")


def _check(scan: ScanResult, *, upgraded: bool) -> int:
    """A single SMTP assessment needs its evidence key only when DNS is primary."""
    primary = scan.summary.quscore
    policy = scan.summary.policy_score if upgraded else primary
    if not isinstance(policy, EmailScore) or policy.scope != "policy" or policy.score is None:
        raise SystemExit("Expected a numeric publisher policy assessment.")
    (finding,) = (item for item in scan.findings if item.rule_id == _RULE)
    (evidence_id,) = finding.evidence_ids
    score = scan.quscore_for(finding)
    if not isinstance(score, EmailScore) or score.scope != "transport":
        raise SystemExit("SMTP finding lost its transport assessment.")
    if upgraded:
        if score != primary or score.score is None or score.transport != "encrypted":
            raise SystemExit("The verified negotiation must earn its own primary grade.")
        if scan.summary.delivery_scores:
            raise SystemExit("The primary transport score was duplicated.")
        _check_replay(scan, score)
    else:
        if score.score is not None or score.rating is not None or score.transport != "unknown":
            raise SystemExit("An EHLO offer alone must remain ungraded.")
        if scan.summary.delivery_scores != {evidence_id: score}:
            raise SystemExit("Missing ungraded SMTP assessment under its evidence ID.")
        if scan.summary.policy_score is not None:
            raise SystemExit("The primary policy score was duplicated.")
    reason = _check_exports(scan, finding, score)
    points = score.score if score.score is not None else "ungraded"
    print(f"PASS · DNS {policy.score} · SMTP {score.transport} {points} · {reason}")
    return policy.score


if __name__ == "__main__":
    (port,) = sys.argv[1:]
    target = smtp_target(f"smtp://{_DOMAIN}:{int(port)}")
    resolver = mail_resolver(_DOMAIN)
    if target is None or resolver is None or resolver.zone != _DOMAIN:
        raise SystemExit("Configure the qureddy.test mail lab first.")
    records = policy_records(_DOMAIN, resolver)
    if mx_routes(response_for(records, _DOMAIN, "MX")) != {_DOMAIN}:
        raise SystemExit("Expected the local SMTP proxy as the only MX.")
    unknown = _check(_replay(records, _observe(target, upgrade=False)), upgraded=False)
    verified = _check(_replay(records, _observe(target, upgrade=True)), upgraded=True)
    if unknown != verified:
        raise SystemExit("SMTP changed the score for the same publisher records.")
