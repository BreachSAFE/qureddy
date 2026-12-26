# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Scope each coverage statement to observations the producer supplied.

local → signatures, session, certificate, route and receiver
provider → compliance and daily rates
DNS records → response availability and local DNSSEC validation coverage
Domain findings → publication coverage, distinct from recorded peer checks
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from qureddy.core.coverage import CoverageReceipt, CoverageState
from qureddy.scanners.common.dns_evidence import dns_collection_coverage

if TYPE_CHECKING:
    from collections.abc import Iterator

    from qureddy.core.email import EmailReceipt, MailDelivery, PostmasterReport
    from qureddy.core.email_policy import MailRoute, MailSession
    from qureddy.core.models import Finding


_PROVIDER = "Postmaster v2"


def dane_coverage(findings: tuple[Finding, ...]) -> CoverageReceipt:
    """A response can complete collection without establishing SMTP TLSA publication."""
    finding = next((row for row in findings if row.rule_id == "email.dane"), None)
    if finding is None:
        state, reason = CoverageState.NOT_RUN, "No recipient MX observation"
    elif finding.finding_type == "email.dane.not_applicable":
        state, reason = CoverageState.NOT_RUN, "Null MX excludes inbound SMTP"
    elif finding.finding_type == "email.dane.observed":
        state, reason = CoverageState.COMPLETE, "Secure TLSA reported on all routes"
    elif finding.finding_type == "email.dane.missing":
        state, reason = CoverageState.COMPLETE, "TLSA absence reported on a route"
    else:
        state = CoverageState.PARTIAL
        reason = {
            "email.dane.invalid": "Invalid MX or TLSA evidence",
            "email.dane.review": "Insecure or unsupported route",
        }.get(finding.finding_type, "Route or DNSSEC evidence incomplete")
    return CoverageReceipt(
        collector="DANE", scope="SMTP DANE publication", state=state, reason=reason
    )


def add_publication_coverage(
    coverage: tuple[CoverageReceipt, ...],
    findings: tuple[Finding, ...],
    sts: CoverageReceipt | None = None,
) -> tuple[CoverageReceipt, ...]:
    """Keep publisher assessments next to DNS, ahead of delivery and provider coverage."""
    last = max((i for i, row in enumerate(coverage) if row.collector == "DNSSEC"), default=-1)
    position = last + 1
    publication: tuple[CoverageReceipt, ...] = (dane_coverage(findings),)
    if sts is not None:
        publication += (sts,)
    return (*coverage[:position], *publication, *coverage[position:])


def email_coverage(receipt: EmailReceipt, *, resolved: bool = False) -> Iterator[CoverageReceipt]:
    """Receiver, route and provider results have independent availability."""
    messages = receipt.messages
    yield from dns_collection_coverage(
        receipt.dns,
        collector="DNS" if resolved else "import",
        scope=_dns_scope(receipt, resolved=resolved),
    )
    if not messages:
        yield _receipt("Delivery", CoverageState.NOT_RUN, "No saved delivery")
    for local in messages:
        for item in _local_coverage(local):
            if resolved:
                yield _inbox_coverage(item)
            elif len(messages) > 1:
                yield item.model_copy(update={"scope": f"{item.scope} ({local.run_id})"})
            else:
                yield item
    yield _provider(receipt.postmaster, daily=False)
    yield _provider(receipt.postmaster, daily=True)


def _inbox_coverage(item: CoverageReceipt) -> CoverageReceipt:
    """Label observations made during this run separately from uploaded receipts."""
    if item.state is CoverageState.NOT_RUN:
        return item
    scope = "Collected message" if item.scope == "Saved delivery" else item.scope
    reason = item.reason.replace("saved signature", "signature") if item.reason else None
    return item.model_copy(update={"collector": "Inbox", "scope": scope, "reason": reason})


def _dns_scope(receipt: EmailReceipt, *, resolved: bool) -> str:
    """Name only the question types actually sent during a live scan."""
    if not resolved:
        return "DNS snapshot"
    scope = "Policy and signing TXT" if receipt.messages else "Email policy TXT"
    routes = (kind for kind in ("MX", "TLSA") if any(r.rrtype == kind for r in receipt.dns))
    return ", ".join((scope, *routes))


def _receipt(scope: str, state: CoverageState, reason: str) -> CoverageReceipt:
    return CoverageReceipt(collector="import", scope=scope, state=state, reason=reason)


def _dkim_coverage(local: MailDelivery) -> CoverageReceipt:
    """Receiving a DKIM verdict does not establish local signature verification."""
    if "malformed_dkim" in local.format_issues:
        return _receipt("DKIM", CoverageState.PARTIAL, "Malformed signature header")
    if local.dkim is None:
        scope = "Local DKIM" if local.policy and local.policy.receiver_dkim else "DKIM"
        return _receipt(scope, CoverageState.NOT_RUN, "No signature examination supplied")
    return _signature_coverage(local)


def _signature_coverage(local: MailDelivery) -> CoverageReceipt:
    """Count signed or explicitly unsigned messages only after a complete parse."""
    signatures = local.signatures
    incomplete = any(sig.verified is None for sig in signatures)
    return _receipt(
        "Saved delivery",
        CoverageState.PARTIAL if incomplete else CoverageState.COMPLETE,
        _count(len(signatures), "saved signature") if signatures else "Unsigned message",
    )


def _local_coverage(local: MailDelivery) -> Iterator[CoverageReceipt]:
    if local.unbound_message:
        yield _receipt("Message format", CoverageState.PARTIAL, "Author could not be established")
        return
    yield _dkim_coverage(local)
    if local.arc:
        checked = local.arc.verification != "unchecked"
        state = CoverageState.COMPLETE if checked else CoverageState.PARTIAL
        yield _receipt("ARC chain", state, local.arc.reason or local.arc.verification)
    yield from _session_coverage(local.transport)
    yield from _route_coverage(local.route)
    yield from _receiver_coverage(local)


def _session_coverage(session: MailSession | None) -> Iterator[CoverageReceipt]:
    """A recorded failure is a known outcome. Coverage describes the import."""
    if session is None:
        check = None
        yield _receipt("SMTP session", CoverageState.NOT_RUN, "No SMTP session supplied")
    else:
        check = session.certificate_validation
        incomplete = session.outcome in {"unknown", "encrypted"} and not session.has_negotiation
        state = CoverageState.PARTIAL if incomplete else CoverageState.COMPLETE
        yield _receipt("SMTP session", state, session.outcome_label)
    state = CoverageState.COMPLETE if check in {"pass", "fail"} else CoverageState.NOT_RUN
    yield _receipt("SMTP certificate", state, check or "No certificate check supplied")


def _receiver_coverage(local: MailDelivery) -> Iterator[CoverageReceipt]:
    """Published sender policy cannot supply a missing receiver observation."""
    policy = local.policy
    if policy:
        if policy.receiver_dkim:
            yield _receipt("Receiver DKIM", CoverageState.COMPLETE, policy.receiver_dkim)
        if policy.receiver_compauth:
            yield _receipt(
                "Composite authentication", CoverageState.COMPLETE, policy.receiver_compauth
            )
    yield _receiver_result("SPF", policy.receiver_spf if policy else None)
    yield _receiver_result("DMARC", policy.receiver_dmarc if policy else None)


def _receiver_result(method: str, result: str | None) -> CoverageReceipt:
    """Coverage measures availability. A recorded failure is still a known result."""
    state = CoverageState.COMPLETE if result else CoverageState.NOT_RUN
    return _receipt(f"Receiver {method}", state, result or "No result supplied")


def _route_state(
    result: str | None, indicator: str | None, *, complete: tuple[str, ...]
) -> CoverageState:
    """An indicator, stale cache or DNSSEC state alone cannot establish enforcement."""
    if result in complete:
        return CoverageState.COMPLETE
    if result or indicator:
        return CoverageState.PARTIAL
    return CoverageState.NOT_RUN


def _route_coverage(route: MailRoute | None) -> Iterator[CoverageReceipt]:
    if route is None:
        yield _receipt("MTA-STS policy", CoverageState.NOT_RUN, "No policy supplied")
        yield _receipt("DANE association", CoverageState.NOT_RUN, "No association result supplied")
        return
    sts = _route_state(route.sts_fetch, route.sts_id, complete=("validated",))
    dane = _route_state(route.tlsa, route.dnssec, complete=("match", "mismatch"))
    yield _receipt("MTA-STS policy", sts, route.sts_fetch or "No policy body supplied")
    yield _receipt("DANE association", dane, route.tlsa or "No association result supplied")


def _provider(google: PostmasterReport | None, *, daily: bool) -> CoverageReceipt:
    if google is None:
        state, reason = CoverageState.NOT_RUN, "No response supplied"
    elif daily:
        state, reason = _daily_status(google)
    else:
        state, reason = _compliance_status(google)
    return CoverageReceipt(
        collector=_PROVIDER,
        scope="Daily rates" if daily else "Compliance",
        state=state,
        reason=reason,
    )


def _compliance_status(google: PostmasterReport) -> tuple[CoverageState, str]:
    """Standalone verdicts cannot fill missing or unspecified requirement rows."""
    if google.parent_only:
        return CoverageState.PARTIAL, "Parent domain only. No matching child data"
    if not google.compliance:
        if google.verdicts:
            return CoverageState.PARTIAL, "Verdicts only. No requirement rows returned"
        return _response_status(google.compliance, google.compliance_error)
    if (
        "COMPLIANCE_REQUIREMENT_UNSPECIFIED" in google.compliance
        or "STATE_UNSPECIFIED" in google.compliance.values()
        or any(v.status in (None, "STATE_UNSPECIFIED") for v in google.verdicts.values())
    ):
        return CoverageState.PARTIAL, "Unspecified requirement or status"
    return CoverageState.COMPLETE, "Supplied requirements and verdicts only"


def _daily_status(google: PostmasterReport) -> tuple[CoverageState, str]:
    if not google.daily_error:
        if google.partial:
            return CoverageState.PARTIAL, "Additional pages available"
        if google.missing and google.daily is not None:
            missing = _count(google.missing, "requested measurement")
            return CoverageState.PARTIAL, f"{missing} unavailable"
        if google.query and google.daily:
            return CoverageState.COMPLETE, "Requested dates and metrics only"
    return _response_status(google.daily, google.daily_error)


def _response_status(rows: object, error: int | None) -> tuple[CoverageState, str]:
    if error:
        state = CoverageState.PARTIAL if rows else CoverageState.FAILED
        return state, f"Provider HTTP {error}"
    if rows is None:
        return CoverageState.NOT_RUN, "No response supplied"
    if not rows:
        return CoverageState.PARTIAL, "No measurements returned"
    return CoverageState.COMPLETE, "Supplied rows only"


def _count(count: int, name: str) -> str:
    return f"{count} {name}" if count == 1 else f"{count} {name}s"


def postmaster_description(google: PostmasterReport, coverage: tuple[CoverageReceipt, ...]) -> str:
    """Use the canonical scope and reason in exports that omit coverage receipts."""
    requirements = google.compliance or {}
    rows = _count(len(requirements), "compliance row")
    verdicts = _count(len(google.verdicts), "verdict")
    rates = _count(len(google.daily or ()), "daily rate")
    details = [f"Domain aggregates only. Imported {rows}, {verdicts} and {rates}."]
    details.extend(_provider_coverage_details(coverage))
    # Coverage describes availability. A requirement and a similarly named
    # standalone verdict can disagree, so finding-only exports need both (#1620).
    for requirement, status in sorted(requirements.items()):
        details.append(f"Requirement {requirement} {status}.")
    for kind, verdict in sorted(google.verdicts.items()):
        label = kind.replace("_", " ").capitalize()
        reason = f" ({verdict.reason})" if verdict.reason else ""
        details.append(f"{label} verdict {verdict.status or 'missing status'}{reason}.")
    return " ".join(details)


def _provider_coverage_details(coverage: tuple[CoverageReceipt, ...]) -> Iterator[str]:
    """Only the provider's own collectors qualify the imported domain aggregates."""
    for receipt in coverage:
        if receipt.collector == _PROVIDER:
            state = receipt.state.value.replace("_", " ")
            yield f"{receipt.scope} coverage {state} ({receipt.reason})."
