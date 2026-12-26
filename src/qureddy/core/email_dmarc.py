# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""DNS or receipt → applicable tags → effective requests, independent of receiver action."""

from __future__ import annotations

from typing import TYPE_CHECKING, cast

from qureddy.core.email_policy import Disposition, DMARCAlternatives

if TYPE_CHECKING:
    from collections.abc import Mapping

    from qureddy.core.email_policy import DeliveryContext

type DMARCRequest = Disposition | DMARCAlternatives
_TEST: dict[str, Disposition] = {"reject": "quarantine", "quarantine": "none", "none": "none"}


def inherited_policy(author: str, publisher: str | None) -> bool:
    """Compare already scope-checked DNS labels without regard to case (RFC 4343 §3)."""
    return publisher is not None and publisher.lower() != author.lower()


def select_request(
    tags: Mapping[str, str | None], *, inherited: bool, exists: bool | None
) -> tuple[str | None, DMARCRequest]:
    """Apply RFC 9989 §4.7 to validated tags before comparing the two possible requests."""

    def effective(key: str) -> Disposition:
        policy = cast("Disposition", tags.get(key) or "none")
        return _TEST[policy] if tags.get("t") == "y" else policy

    parent = "sp" if inherited and tags.get("sp") else "p"
    if not inherited or not tags.get("np") or exists is True:
        return parent, effective(parent)
    if exists is False:
        return "np", effective("np")
    # Unknown existence cannot select a raw tag, even when test mode makes
    # the resulting requests identical. Keep alternatives in existing/absent order.
    existing, absent = effective(parent), effective("np")
    return None, existing if existing == absent else (existing, absent)


def receipt_request(context: DeliveryContext) -> DMARCRequest | None:
    """Do not infer author-domain existence or receiver action from a saved publisher policy."""
    policy = context.policy
    if not policy or not policy.dmarc or not context.author_domain:
        return None
    inherited = inherited_policy(context.author_domain, policy.policy_domain)
    tags = {"p": policy.dmarc, "sp": policy.sp, "np": policy.np, "t": policy.t}
    return select_request(tags, inherited=inherited, exists=None)[1]
