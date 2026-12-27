# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Construct root asset identities using the declared subject type."""

from __future__ import annotations

from typing import TYPE_CHECKING

from qureddy.core.ids import asset_id
from qureddy.core.models import Asset, EmailDomainTarget

if TYPE_CHECKING:
    from qureddy.core.target_models import DNSDomainTarget, ScanTarget


def build_domain_asset(target: DNSDomainTarget | EmailDomainTarget) -> Asset:
    """A domain keeps its assessment scope even when protocols share its DNS evidence."""
    if isinstance(target, EmailDomainTarget) and target.is_message:
        raise ValueError("a saved message cannot identify a domain asset")
    return Asset(
        id=asset_id(target),
        asset_type=f"{target.scheme}.domain",
        locator=target.locator,
        display_name=target.host,
        protocol=target.scheme,
    )


def build_wallet_asset(target: ScanTarget, network: str | None) -> Asset:
    """Use the normalized account for the asset and keep the provider on the target."""
    if not target.subject:
        raise ValueError("a wallet asset requires an account")
    namespace = f"{target.scheme}:{network}" if network else target.scheme
    return Asset(
        id=asset_id(target),
        asset_type=f"{target.scheme}.account",
        locator=f"{namespace}:{target.subject}",
        display_name=f"{namespace} {target.subject}",
        protocol=target.scheme,
    )


def build_endpoint_asset(target: ScanTarget, *, asset_type: str, protocol: str = "tls") -> Asset:
    """Build the single endpoint ``Asset`` for one scan.

    ``asset_type`` is the protocol-qualified kind (for example, ``ike.endpoint``)
    and ``protocol`` is the transport (defaults to ``tls`` to match ``Asset``'s own
    default). Everything else is identical across scanners.
    """
    return Asset(
        id=asset_id(target, protocol=protocol),
        asset_type=asset_type,
        locator=target.locator,
        display_name=f"{target.host}:{target.port}",
        protocol=protocol,
    )
