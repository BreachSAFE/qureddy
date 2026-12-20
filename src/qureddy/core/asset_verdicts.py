# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Asset-level policy for inventory items without a linked scanner finding."""

from __future__ import annotations

from qureddy.core import ssh_algorithms
from qureddy.core.ciphers import has_weak_cipher
from qureddy.core.vocabulary import Readiness, Severity

type AssetVerdict = tuple[Readiness, Severity]

# NIST SP 800-131A minimum acceptable RSA modulus size for signature generation.
_RSA_MIN_ACCEPTABLE_BITS = 2048


def public_key_verdict(family: str, bits: int | None, *, post_quantum: bool) -> AssetVerdict:
    """Rate the subject key independently of the issuer signature."""
    if post_quantum:
        return Readiness.QUANTUM_SAFE, Severity.LOW
    if family == "RSA" and bits is not None and bits < _RSA_MIN_ACCEPTABLE_BITS:
        return Readiness.CLASSICALLY_WEAK, Severity.HIGH
    return Readiness.QUANTUM_VULNERABLE, Severity.LOW


def ssh_host_key_verdict(name: str) -> AssetVerdict | None:
    """Return the intrinsic posture for an inventoried host key."""
    if ssh_algorithms.weak_host_key_note(name) is not None:
        return Readiness.CLASSICALLY_WEAK, Severity.HIGH
    profile = ssh_algorithms.classify_offered_algorithm("ssh.hostkey", name)
    if profile is None:
        return None
    return public_key_verdict(
        name, None, post_quantum=(profile.nist_quantum_security_level or 0) > 0
    )


def legacy_cipher_verdict(name: str) -> AssetVerdict | None:
    """Only classical weakness belongs on a symmetric asset (#1246)."""
    if has_weak_cipher((name,)):
        return Readiness.CLASSICALLY_WEAK, Severity.HIGH
    return None
