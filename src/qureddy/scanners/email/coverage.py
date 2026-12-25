# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Scope each coverage statement to observations the producer supplied.

local → signatures, session, certificate, route and receiver
provider → compliance and daily rates
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from qureddy.core.coverage import CoverageReceipt, CoverageState

if TYPE_CHECKING:
    from collections.abc import Iterator

    from qureddy.core.email import EmailReceipt, MailDelivery, PostmasterReport
    from qureddy.core.email_policy import MailRoute, MailSession


_PROVIDER = "Postmaster v2"


def email_coverage(receipt: EmailReceipt) -> Iterator[CoverageReceipt]:
    """Receiver, route and provider results have independent availability."""
    if local := receipt.local:
        yield from _local_coverage(local)
    else:
        yield _receipt("Delivery", CoverageState.NOT_RUN, "No saved delivery")
    yield _provider(receipt.postmaster, daily=False)
    yield _provider(receipt.postmaster, daily=True)


def _receipt(scope: str, state: CoverageState, reason: str) -> CoverageReceipt:
    return CoverageReceipt(collector="import", scope=scope, state=state, reason=reason)


def _local_coverage(local: MailDelivery) -> Iterator[CoverageReceipt]:
    if local.dkim is None:
        yield _receipt("DKIM", CoverageState.NOT_RUN, "No signature examination supplied")
    else:
        signatures = local.signatures
        incomplete = any(sig.verified is None for sig in signatures)
        yield _receipt(
            "Saved delivery",
            CoverageState.PARTIAL if incomplete else CoverageState.COMPLETE,
            _count(len(signatures), "saved signature") if signatures else "Unsigned message",
        )
    yield from _session_coverage(local.transport)
    yield from _route_coverage(local.route)
    yield from _receiver_coverage(local)


def _session_coverage(session: MailSession | None) -> Iterator[CoverageReceipt]:
    """A recorded failure is a known outcome. Coverage describes the import."""
    if session is None:
        yield _receipt("SMTP session", CoverageState.NOT_RUN, "No SMTP session supplied")
    else:
        incomplete = session.outcome in {"unknown", "encrypted"} and not session.has_negotiation
        state = CoverageState.PARTIAL if incomplete else CoverageState.COMPLETE
        yield _receipt("SMTP session", state, session.outcome_label)
    check = session.certificate_validation if session else None
    state = CoverageState.COMPLETE if check in {"pass", "fail"} else CoverageState.NOT_RUN
    yield _receipt("SMTP certificate", state, check or "No certificate check supplied")


def _receiver_coverage(local: MailDelivery) -> Iterator[CoverageReceipt]:
    """Published sender policy cannot supply a missing receiver observation."""
    policy = local.policy
    for name, result in (
        ("SPF", policy.receiver_spf if policy else None),
        ("DMARC", policy.receiver_dmarc if policy else None),
    ):
        state = CoverageState.COMPLETE if result else CoverageState.NOT_RUN
        yield _receipt(f"Receiver {name}", state, result or "No result supplied")


def _route_coverage(route: MailRoute | None) -> Iterator[CoverageReceipt]:
    """An indicator, stale cache or DNSSEC state alone cannot establish enforcement."""
    status = CoverageState
    if route is None:
        yield _receipt("MTA-STS policy", status.NOT_RUN, "No policy supplied")
        yield _receipt("DANE association", status.NOT_RUN, "No association result supplied")
        return
    if route.sts_fetch == "validated":
        state = status.COMPLETE
    elif route.sts_fetch or route.sts_id:
        state = status.PARTIAL
    else:
        state = status.NOT_RUN
    yield _receipt("MTA-STS policy", state, route.sts_fetch or "No policy body supplied")
    if route.tlsa in {"match", "mismatch"}:
        state = status.COMPLETE
    elif route.dnssec or route.tlsa:
        state = status.PARTIAL
    else:
        state = status.NOT_RUN
    yield _receipt("DANE association", state, route.tlsa or "No association result supplied")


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
    if google.verdicts and not google.compliance:
        return CoverageState.PARTIAL, "Verdicts only. No requirement rows returned"
    if google.compliance:
        unknown = (
            "COMPLIANCE_REQUIREMENT_UNSPECIFIED" in google.compliance
            or "STATE_UNSPECIFIED" in google.compliance.values()
            or any(v.status in (None, "STATE_UNSPECIFIED") for v in google.verdicts.values())
        )
        if unknown:
            return CoverageState.PARTIAL, "Unspecified requirement or status"
        return CoverageState.COMPLETE, "Supplied requirements and verdicts only"
    return _response_status(google.compliance, google.compliance_error)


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
    for receipt in coverage:
        if receipt.collector != _PROVIDER:
            continue
        state = receipt.state.value.replace("_", " ")
        details.append(f"{receipt.scope} coverage {state} ({receipt.reason}).")
    # Coverage describes availability. A requirement and a similarly named
    # standalone verdict can disagree, so finding-only exports need both (#1620).
    for requirement, status in sorted(requirements.items()):
        details.append(f"Requirement {requirement} {status}.")
    for kind, verdict in sorted(google.verdicts.items()):
        label = kind.replace("_", " ").capitalize()
        reason = f" ({verdict.reason})" if verdict.reason else ""
        details.append(f"{label} verdict {verdict.status or 'missing status'}{reason}.")
    return " ".join(details)
