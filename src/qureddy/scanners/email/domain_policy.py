# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""DNS observations → usable answers → policy findings with exact supporting questions.

Omitted, errored and bogus observations cannot prove absence. Negative answers
can. No policy here supplies a delivery outcome, signature verdict or PQ points.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from qureddy.core.dns import response_for
from qureddy.core.email import bimi_owner
from qureddy.scanners.common.dmarc import assess_dmarc
from qureddy.scanners.common.spf import assess_spf
from qureddy.scanners.common.transport_policy import assess_dane, assess_mta_sts, assess_tls_rpt
from qureddy.scanners.email.bimi import publication

if TYPE_CHECKING:
    from qureddy.core.dns import DNSRecord
    from qureddy.core.email_dmarc import DMARCRequest
    from qureddy.core.email_sts import STSObservation
    from qureddy.scanners.common.dmarc import PolicyQuestions

type _Check = tuple[str, str, str]


def _usable(records: tuple[DNSRecord, ...]) -> tuple[DNSRecord, ...]:
    """A bogus DNSSEC response is unusable even when its status says answer."""
    return tuple(row for row in records if row.usable_response)


def has_policy_answer(domain: str, records: tuple[DNSRecord, ...]) -> bool:
    """An optional branding answer cannot establish that mail policy was reachable."""
    return any(row.name != bimi_owner(domain) for row in _usable(records))


def assess_domain(
    domain: str, records: tuple[DNSRecord, ...], sts_policy: str | STSObservation | None = None
) -> tuple[dict[str, PolicyQuestions], list[_Check], DMARCRequest | None]:
    """Bind DMARC existence evidence to the exact author name before redaction."""
    name = domain.lower().removesuffix(".")
    usable = _usable(records)
    txt = {row.name: row.values for row in usable if row.rrtype == "TXT"}
    mx = response_for(records, name, "MX")
    # Failed questions explain an unresolved inherited np choice even without a usable reply.
    author = tuple(row for row in records if row.name == name)
    questions, dmarc, request = assess_dmarc(name, txt, author)
    status, detail = assess_spf(txt.get(name))
    if status == "broad_pass":
        status = "review"
    checks = [(f"email.spf.{status}", "SPF sender policy", detail), *dmarc]
    status, detail = assess_mta_sts(txt.get(f"_mta-sts.{name}"), sts_policy, mx)
    checks.append((f"email.mta_sts.{status}", "MTA-STS transport policy", detail))
    status, detail, tlsa_owners = assess_dane(mx, records)
    checks.append((f"email.dane.{status}", "SMTP DANE publication", detail))
    status, detail = assess_tls_rpt(txt.get(f"_smtp._tls.{name}"))
    checks.append((f"email.tls_rpt.{status}", "SMTP TLS reporting", detail))
    if brand := publication(name, records):
        status, detail, _ = brand
        checks.append((f"email.bimi.{status}", "BIMI brand indicator", detail))
    questions["email.dane"] = tuple((owner, "TLSA") for owner in sorted(tlsa_owners))
    return questions, checks, request
