# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Regression tests for stable asset identity and run-unique scan identity.

ScanTarget -> asset_id(target) -> stable logical asset
          -> scan_id(target) -> unique execution
"""

from __future__ import annotations

from qureddy.core.ids import asset_id, canonical_asset_identity, scan_id
from qureddy.core.targets import parse_target


def test_same_logical_endpoint_has_stable_asset_id() -> None:
    first = parse_target("example.com:443")
    second = parse_target("example.com:443")

    assert asset_id(first) == asset_id(second)
    assert asset_id(first).startswith("qr-asset-tls-example-com-443-")


def test_asset_identity_changes_with_sni_but_ignores_execution_time() -> None:
    target = parse_target("192.0.2.10:443", sni_override="example.com")
    other_sni = parse_target("192.0.2.10:443", sni_override="other.example")

    assert asset_id(target) != asset_id(other_sni)
    assert "192.0.2.10" in canonical_asset_identity(target)


def test_scan_id_is_target_hint_with_unique_high_entropy_suffix() -> None:
    target = parse_target("example.com:443")

    first = scan_id(target, scanner_name="tls")
    second = scan_id(target, scanner_name="tls")

    assert first.startswith("qr-scan-tls-example-com-443-")
    assert second.startswith("qr-scan-tls-example-com-443-")
    assert first != second
    assert len(first.rsplit("-", 1)[-1]) == 20


def test_wallet_subject_contributes_to_asset_identity() -> None:
    first = parse_target("mempool.space:443")
    first = first.model_copy(update={"scheme": "btc", "subject": "bc1qfirst"})
    second = first.model_copy(update={"subject": "bc1qsecond"})

    assert asset_id(first) != asset_id(second)
