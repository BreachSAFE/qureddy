# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""An attempted MTA-STS fetch must leave evidence on the right policy receipt (#1670).

Use the running qureddy.test CoreDNS service. Obtain the route and indicator from
live DNS. Compare the recorded state before and after a failed loopback request.
"""

from __future__ import annotations

import csv
import io
import socket
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

from qureddy.core.dns import response_for
from qureddy.core.email import EmailReceipt, MailDelivery
from qureddy.core.email_policy import MailRoute
from qureddy.core.email_routes import mx_routes
from qureddy.core.email_score import EmailScore
from qureddy.core.models import ScanResult
from qureddy.output.csv_prisma import render_prisma_csv
from qureddy.scanners.common.dns_resolver import mail_resolver
from qureddy.scanners.email.publisher import policy_records
from qureddy.scanners.email.report import import_email
from qureddy.scanners.email.sts_https import _fetch, _indicator

_DOMAIN = "qureddy.test"
_GAP = "email.mta_sts.fetch_failed"


def _observe() -> tuple[MailRoute, MailRoute]:
    """Keep a local port reserved without listening so the HTTPS request fails."""
    resolver = mail_resolver(_DOMAIN)
    if not resolver or resolver.zone != _DOMAIN:
        raise SystemExit("Configure the qureddy.test DNS lab first.")
    records = policy_records(_DOMAIN, resolver)
    indicator = _indicator(_DOMAIN, records)
    mx = response_for(records, _DOMAIN, "MX")
    hosts = mx_routes(mx)
    if not indicator or not mx or not hosts or len(hosts) != 1:
        raise SystemExit("Expected an MTA-STS indicator and exactly one local route.")
    before = MailRoute(
        recipient_domain=_DOMAIN, mx=next(iter(hosts)), observed_at=mx.observed_at, sts_id=indicator
    )
    with socket.socket() as reserve:
        reserve.bind(("127.0.0.1", 0))
        fetch = _fetch(_DOMAIN, reserve.getsockname()[1], indicator, hosts)
    if fetch.result != "unavailable":
        raise SystemExit("Expected a connection failure.")
    after = before.model_copy(update={"sts_fetch": fetch.result, "observed_at": fetch.observed_at})
    return before, after


def _check(route: MailRoute) -> int:
    """Only the attempted route may carry uncertainty across JSON and CSV."""
    local = MailDelivery.model_validate(
        {"author_domain": _DOMAIN, "run_id": uuid4().hex, "route": route}
    )
    with TemporaryDirectory() as directory:
        receipt = Path(directory) / "capture.json"
        receipt.write_text(EmailReceipt(local=local).model_dump_json(exclude_unset=True))
        report = import_email(None, receipt)
    result = ScanResult.model_validate_json(report.model_dump_json())
    score = result.summary.quscore
    expected = (_GAP,) if route.sts_fetch else ()
    if not isinstance(score, EmailScore) or score.scope != "policy" or score.score is None:
        raise SystemExit("Missing route policy score.")
    if score.policy_gaps != expected:
        raise SystemExit("Missing or unexpected MTA-STS gap.")
    stream = io.StringIO()
    render_prisma_csv(result, stream)
    (row,) = csv.DictReader(io.StringIO(stream.getvalue()))
    if (_GAP in row["Description"]) != bool(expected):
        raise SystemExit("Exported MTA-STS status differs from JSON.")
    print(route.sts_fetch or "unattempted", score.score, score.policy_gaps)
    return score.score


if __name__ == "__main__":
    original, unavailable = _observe()
    if _check(original) != _check(unavailable):
        raise SystemExit("Failed retrieval changed indicator credit.")
    print("PASS · attempted fetch preserved separately from recorded indicator")
