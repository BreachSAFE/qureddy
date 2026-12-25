# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Report target + optional child locator → canonical logical asset → identity hash."""

from __future__ import annotations

import hashlib
import json
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from qureddy.core.models import ReportTarget

WALLET_SCHEMES = frozenset({"btc", "eth", "ltc"})


def _identity_host(target: ReportTarget, *, wallet: bool) -> str | None:
    """Wallet identity follows the account, not the configured indexer."""
    if target.scheme == "cert":
        return target.original_input
    return None if wallet else target.host.lower()


def canonical_asset_identity(
    target: ReportTarget, *, protocol: str | None = None, scope: str | None = None
) -> str:
    """Serialize the logical target fields used for stable asset identity."""
    logical_protocol = protocol or target.scheme
    wallet_asset = logical_protocol in WALLET_SCHEMES
    fields = {
        "scheme": target.scheme,
        "host": _identity_host(target, wallet=wallet_asset),
        "port": None if wallet_asset or target.scheme == "cert" else target.port,
        "sni": None if wallet_asset else target.sni.lower() if target.sni is not None else None,
        "subject": target.subject,
        "starttls_mode": (
            target.starttls_mode.value if target.starttls_mode and not wallet_asset else None
        ),
        "protocol": logical_protocol,
    }
    if scope is not None:
        fields["scope"] = scope
    return json.dumps(fields, sort_keys=True, separators=(",", ":"))


def asset_identity_hash(
    target: ReportTarget, *, protocol: str | None = None, scope: str | None = None
) -> str:
    """Return the full SHA-256 identity hash behind an asset ID."""
    identity = canonical_asset_identity(target, protocol=protocol, scope=scope)
    return hashlib.sha256(identity.encode("utf-8")).hexdigest()
