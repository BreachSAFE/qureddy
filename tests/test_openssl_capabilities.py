# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Hermetic tests for target-free OpenSSL inventory discovery."""

from __future__ import annotations

from unittest.mock import patch

import pytest

from qureddy.core.errors import LocalOpenSSLBroken
from qureddy.scanners.tls.openssl_probe._capability_io import parse_tls_list
from qureddy.scanners.tls.openssl_probe.capability import probe_inventories


def test_parse_tls_list_discards_heading_and_preserves_order() -> None:
    assert parse_tls_list(
        "TLS 1.3 supported groups:\n  X25519MLKEM768:x25519:secp256r1:x25519\nignored heading\n"
    ) == [
        "X25519MLKEM768",
        "x25519",
        "secp256r1",
    ]


def test_probe_inventories_uses_only_supported_local_list_commands() -> None:
    with patch(
        "qureddy.scanners.tls.openssl_probe.capability.run_openssl",
        side_effect=[
            "TLS 1.3 supported groups:\nX25519MLKEM768:x25519\n",
            "ed25519:mldsa65:ed25519\n",
        ],
    ) as run:
        inventories = probe_inventories("/fixture/openssl", timeout_seconds=7)

    assert inventories.kex_groups == ("X25519MLKEM768", "x25519")
    assert inventories.signature_algorithms == ("ed25519", "mldsa65")
    assert run.call_args_list[0].args == (["/fixture/openssl", "list", "-tls1_3", "-tls-groups"],)
    assert run.call_args_list[1].args == (
        ["/fixture/openssl", "list", "-tls-signature-algorithms"],
    )
    assert all(call.kwargs == {"timeout_seconds": 7} for call in run.call_args_list)


@pytest.mark.parametrize("outputs", [("", "ed25519"), ("x25519", "")])
def test_empty_inventory_is_unavailable(outputs: tuple[str, str]) -> None:
    with (
        patch("qureddy.scanners.tls.openssl_probe.capability.run_openssl", side_effect=outputs),
        pytest.raises(LocalOpenSSLBroken, match="empty TLS inventory"),
    ):
        probe_inventories("/fixture/openssl")
