# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""SSH CBOM readiness/severity parity checks."""

from __future__ import annotations

from typing import TYPE_CHECKING

from qureddy.output.cbom_legacy import _legacy_cipher_verdict
from tests.test_ssh_scanner import _cbom_components, _run

if TYPE_CHECKING:
    from qureddy.core.models import ScanResult


def _verdict(result: ScanResult, name: str) -> dict[str, str]:
    component = _cbom_components(result)[f"crypto/algorithm/{name}"]
    return {
        item["name"]: item["value"]
        for item in component["properties"]
        if item["name"] in {"qureddy:readiness", "qureddy:severity"}
    }


def test_840_ssh_weak_cipher_matches_legacy_tls_readiness_and_ssh_finding() -> None:
    result = _run(("curve25519-sha256",), ("ssh-rsa",), ciphers=("3des-cbc",), macs=("hmac-md5",))
    tls = {p.name: p.value for p in _legacy_cipher_verdict("DES-CBC3-SHA")}
    assert tls["qureddy:readiness"] == "classically_weak"
    for name in ("3des-cbc", "hmac-md5", "ssh-rsa"):
        assert _verdict(result, name) == {
            "qureddy:readiness": tls["qureddy:readiness"],
            "qureddy:severity": "medium",
        }


def test_840_ssh_unflagged_transport_has_no_fabricated_verdict() -> None:
    result = _run(
        ("curve25519-sha256",),
        ("ssh-ed25519",),
        ciphers=("aes256-ctr", "future-cipher-999"),
        macs=("hmac-sha2-256",),
    )
    for name in ("aes256-ctr", "hmac-sha2-256", "future-cipher-999"):
        assert _verdict(result, name) == {}


def test_ssh_offer_and_classical_alternative_preserve_finding_postures() -> None:
    result = _run(("mlkem768x25519-sha256", "curve25519-sha256"), ("ssh-ed25519",))
    assert _verdict(result, "mlkem768x25519-sha256") == {
        "qureddy:readiness": "unknown",
        "qureddy:severity": "info",
    }
    assert _verdict(result, "curve25519-sha256") == {
        "qureddy:readiness": "unknown",
        "qureddy:severity": "low",
    }
    assert _verdict(result, "ssh-ed25519")["qureddy:readiness"] == "quantum_vulnerable"


def test_ssh_weak_kex_outranks_classical_finding_only_for_the_linked_group() -> None:
    weak = "diffie-hellman-group1-sha1"
    result = _run((weak, "curve25519-sha256"), ("ssh-ed25519",))
    for findings in (result.findings, tuple(reversed(result.findings))):
        scan = result.model_copy(update={"findings": findings})
        assert _verdict(scan, weak)["qureddy:readiness"] == "classically_weak"
        assert _verdict(scan, "curve25519-sha256")["qureddy:readiness"] == "quantum_vulnerable"


def test_ssh_unlinked_offer_never_implies_negotiation() -> None:
    result = _run(("mlkem768x25519-sha256",), ("ssh-rsa", "unknown-vendor"))
    scan = result.model_copy(update={"findings": ()})
    assert _verdict(scan, "mlkem768x25519-sha256") == {}
    assert _verdict(scan, "ssh-rsa")["qureddy:readiness"] == "classically_weak"
    assert _verdict(scan, "unknown-vendor") == {}
