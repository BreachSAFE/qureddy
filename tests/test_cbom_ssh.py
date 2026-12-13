# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""SSH CBOM readiness/severity parity checks."""

from __future__ import annotations

from cyclonedx.model import Property

from qureddy.output.cbom_ssh import (
    _ssh_cipher_verdict,
    _ssh_host_key_verdict,
    _ssh_kex_verdict,
    _ssh_mac_verdict,
)


def _values(properties: list[Property]) -> dict[str, str]:
    return {property_.name: property_.value for property_ in properties}


def test_840_ssh_weak_cipher_matches_legacy_tls_verdict() -> None:
    assert _values(_ssh_cipher_verdict("3des-cbc")) == {
        "qureddy:readiness": "classically_weak",
        "qureddy:severity": "high",
    }


def test_840_ssh_classical_transport_is_quantum_vulnerable() -> None:
    assert _values(_ssh_cipher_verdict("aes256-ctr"))["qureddy:readiness"] == ("quantum_vulnerable")
    assert _values(_ssh_mac_verdict("hmac-sha2-256"))["qureddy:readiness"] == ("quantum_vulnerable")


def test_840_ssh_unknown_cipher_has_no_fabricated_verdict() -> None:
    assert _ssh_cipher_verdict("future-cipher-999") == []


def test_840_ssh_kex_and_host_key_keep_distinct_postures() -> None:
    assert _values(_ssh_kex_verdict("mlkem768x25519-sha256"))["qureddy:readiness"] == (
        "transitional_hybrid"
    )
    assert _values(_ssh_kex_verdict("curve25519-sha256"))["qureddy:readiness"] == (
        "quantum_vulnerable"
    )
    assert _values(_ssh_host_key_verdict("ssh-rsa"))["qureddy:readiness"] == ("classically_weak")
