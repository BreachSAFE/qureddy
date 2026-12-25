# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""RFC 10015 suite identities and their effect on a saved TLS 1.2 hop."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

import pytest

from qureddy.core.tls_cipher_suites import _IANA_BY_CODEPOINT, cipher_suite_identity
from qureddy.core.tls_kex_policy import tls12_key_exchange_policy
from qureddy.scanners.email.report import import_email
from tests._email_score import assert_email_score

_RECEIPT = Path(__file__).parent / "fixtures/email/delivery.json"


def test_rfc10015_tables_keep_distinct_constructions() -> None:
    """Count canonical suites once per RFC 10015 §5 table, independent of OpenSSL aliases."""
    rules: Counter[str] = Counter()
    for suite, _ in _IANA_BY_CODEPOINT.values():
        policy = tls12_key_exchange_policy(suite)
        if policy:
            rules[policy.reason_code] += 1
    assert rules == {
        "tls12.non_ephemeral_ffdh": 62,
        "tls12.non_ephemeral_ecdh": 39,
        "tls12.ffdh": 69,
        "tls12.static_rsa": 52,
    }


def test_aliases_keep_the_same_codepoint_and_policy() -> None:
    """New canonical names must leave every existing observed spelling unambiguous."""
    for point, (suite, aliases) in _IANA_BY_CODEPOINT.items():
        policy = tls12_key_exchange_policy(suite)
        for spelling in (suite, *aliases):
            assert cipher_suite_identity(spelling) == (suite, (spelling, point))
            assert tls12_key_exchange_policy(spelling) == policy


@pytest.mark.parametrize(
    ("suite", "point", "code"),
    [
        ("TLS_DH_RSA_WITH_AES_128_GCM_SHA256", "0x00,0xA0", "tls12.non_ephemeral_ffdh"),
        ("TLS_ECDH_ECDSA_WITH_CAMELLIA_128_CBC_SHA256", "0xC0,0x74", "tls12.non_ephemeral_ecdh"),
        ("TLS_DHE_RSA_WITH_CAMELLIA_128_GCM_SHA256", "0xC0,0x7C", "tls12.ffdh"),
        ("TLS_RSA_PSK_WITH_NULL_SHA256", "0x00,0xB8", "tls12.static_rsa"),
    ],
)
def test_saved_suite_identifies_policy_without_a_group(
    tmp_path: Path, suite: str, point: str, code: str
) -> None:
    """One IANA example per table exercises a selection missing from the old registry."""
    assert cipher_suite_identity(suite) == (suite, (suite, point))
    receipt = json.loads(_RECEIPT.read_bytes())
    receipt["local"]["transport"].update(tls="TLSv1.2", cipher=suite, group=None)
    path = tmp_path / "mail.json"
    path.write_text(json.dumps(receipt))
    scan = import_email(None, path)
    assert scan.summary.interpretation
    assert code in scan.summary.interpretation.reason_codes
    score = assert_email_score(scan, "message", "graded")
    assert (score.status, score.smtp_tls_points) == ("adverse", None)
    assert code in score.transport_issues


@pytest.mark.parametrize(
    "suite", ["TLS_DH_RSA_WITH_AES_128_GCM_SHA256_EXTRA", "TLS_ECDH_RSA_WITH_"]
)
def test_partial_or_extended_suite_has_no_registry_identity(suite: str) -> None:
    """A familiar construction prefix alone cannot identify a registered suite."""
    assert cipher_suite_identity(suite) == (suite, ())
    assert tls12_key_exchange_policy(suite) is None
