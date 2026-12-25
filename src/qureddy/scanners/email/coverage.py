# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Scope every coverage statement to the observations the producer supplied."""

from __future__ import annotations

from typing import TYPE_CHECKING

from qureddy.core.coverage import CoverageReceipt, CoverageState

if TYPE_CHECKING:
    from collections.abc import Iterator

    from qureddy.core.email import EmailReceipt, MailDelivery, PostmasterReport
    from qureddy.core.email_policy import MailRoute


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
            f"{len(signatures)} saved signatures" if signatures else "Unsigned message",
        )
    if local.transport is None:
        yield _receipt("SMTP session", CoverageState.NOT_RUN, "No SMTP session supplied")
    elif local.dkim is None or local.route:
        yield _receipt("SMTP session", CoverageState.COMPLETE, "One saved connection")
    if local.route:
        yield from _route_coverage(local.route)
    if local.policy and local.policy.authserv_id:
        for name, result in (
            ("SPF", local.policy.receiver_spf),
            ("DMARC", local.policy.receiver_dmarc),
        ):
            state = CoverageState.COMPLETE if result else CoverageState.NOT_RUN
            yield _receipt(f"Receiver {name}", state, result or "No result supplied")


def _route_coverage(route: MailRoute) -> Iterator[CoverageReceipt]:
    """An indicator, stale cache or DNSSEC state alone cannot establish enforcement."""
    status = CoverageState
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
    status = CoverageState
    rows = (google.daily if daily else google.compliance) if google else None
    error = (google.daily_error if daily else google.compliance_error) if google else None
    if error:
        state, reason = (status.PARTIAL if rows else status.FAILED), f"Provider HTTP {error}"
    elif google and not daily and google.parent_only:
        state, reason = status.PARTIAL, "Parent domain only. No matching child data"
    elif rows is None:
        state, reason = status.NOT_RUN, "No response supplied"
    elif daily and google and google.partial:
        state, reason = status.PARTIAL, "Additional pages available"
    elif daily and google and google.missing:
        state, reason = status.PARTIAL, f"{google.missing} requested measurements unavailable"
    elif not rows:
        state, reason = status.PARTIAL, "No measurements returned"
    else:
        state, reason = status.COMPLETE, "Supplied rows only"
    return CoverageReceipt(
        collector="Postmaster v2",
        scope="Daily rates" if daily else "Compliance",
        state=state,
        reason=reason,
    )
