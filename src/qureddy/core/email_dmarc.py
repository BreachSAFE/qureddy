# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Publisher disposition → test-mode request, independent of any receiver decision."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from qureddy.core.email_policy import DeliveryContext, Disposition

_TEST: dict[str, Disposition] = {"reject": "quarantine", "quarantine": "none", "none": "none"}


def effective_request(policy: Disposition, *, testing: bool) -> Disposition:
    """RFC 9989 §4.7. A test request steps down once, stopping at none."""
    return _TEST[policy] if testing else policy


def receipt_request(context: DeliveryContext) -> Disposition | None:
    """Do not infer author-domain existence or receiver action from a saved publisher policy."""
    policy = context.policy
    if not policy or not policy.dmarc:
        return None
    selected = policy.dmarc
    if policy.policy_domain and policy.policy_domain.lower() != context.author_domain:
        selected = policy.sp or selected
        if policy.np is not None and policy.np != selected:
            return None
    return effective_request(selected, testing=policy.t == "y")
