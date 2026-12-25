# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Publisher disposition → test-mode request, independent of any receiver decision."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Mapping
    from typing import Literal

    from qureddy.core.email_policy import DeliveryContext, Disposition

_TEST: dict[str, Disposition] = {"reject": "quarantine", "quarantine": "none", "none": "none"}


def effective_request(policy: Disposition, *, testing: bool) -> Disposition:
    """RFC 9989 §4.7. A test request steps down once, stopping at none."""
    return _TEST[policy] if testing else policy


def inherited_policy(author: str, publisher: str | None) -> bool:
    """Compare already scope-checked DNS labels without regard to case (RFC 4343 §3)."""
    return publisher is not None and publisher.lower() != author.lower()


def policy_tag(
    tags: Mapping[str, str | None], *, inherited: bool, exists: bool | None
) -> Literal["p", "sp", "np"] | None:
    """RFC 9989 §4.7. Only a known subdomain can use sp or np."""
    if not inherited:
        return "p"
    parent: Literal["p", "sp"] = "sp" if tags.get("sp") is not None else "p"
    if (np := tags.get("np")) is None:
        return parent
    if exists is None and np != (tags.get(parent) or "none"):
        return None
    return "np" if exists is False else parent


def receipt_request(context: DeliveryContext) -> Disposition | None:
    """Do not infer author-domain existence or receiver action from a saved publisher policy."""
    policy = context.policy
    if not policy or not policy.dmarc or not context.author_domain:
        return None
    inherited = inherited_policy(context.author_domain, policy.policy_domain)
    tags = {"p": policy.dmarc, "sp": policy.sp, "np": policy.np}
    key = policy_tag(tags, inherited=inherited, exists=None)
    if key is None or (selected := tags[key]) is None:
        return None
    return effective_request(selected, testing=policy.t == "y")
