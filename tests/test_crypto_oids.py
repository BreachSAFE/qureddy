# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""OID registry checks for standalone CBOM cipher identities."""

from __future__ import annotations

import pytest

from qureddy.core.crypto_oids import algorithm_oid


@pytest.mark.parametrize(
    ("name", "oid"),
    [
        ("des-cbc", "1.3.14.3.2.7"),
        ("rc4", "1.2.840.113549.3.4"),
        ("rc2-cbc", "1.2.840.113549.3.2"),
        ("des-ede3-cbc", "1.2.840.113549.3.7"),
        ("aes-128-cbc", "2.16.840.1.101.3.4.1.2"),
        ("aes-128-gcm", "2.16.840.1.101.3.4.1.6"),
        ("aes-192-cbc", "2.16.840.1.101.3.4.1.22"),
        ("aes-192-gcm", "2.16.840.1.101.3.4.1.26"),
        ("aes-256-cbc", "2.16.840.1.101.3.4.1.42"),
        ("aes-256-gcm", "2.16.840.1.101.3.4.1.46"),
    ],
)
def test_standalone_cipher_oid(name: str, oid: str) -> None:
    assert algorithm_oid(name) == oid


@pytest.mark.parametrize("name", ["AES128-GCM-SHA256", "DES-CBC3-SHA", "ssh-aes128-cbc"])
def test_packed_suite_has_no_cipher_oid(name: str) -> None:
    """Do not attach a constituent-cipher OID to a packed suite component."""
    assert algorithm_oid(name) is None
