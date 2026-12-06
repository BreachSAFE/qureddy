# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: Apache-2.0
"""Signature observations must not become unsupported key-recovery claims.

Synthetic (r, s) records -> Bitcoin recorder -> evidence-bounded findings.
No real signer, private key, or network access is involved in these fixtures.
"""

from __future__ import annotations

import pytest

from qureddy.core.models import Asset
from qureddy.core.vocabulary import ObservationType, Readiness, Severity
from qureddy.scanners.wallet.bitcoin_records import record_bitcoin_chain
from qureddy.scanners.wallet.indexer import ChainFacts, Signature
from qureddy.scanners.wallet.record import Builder


def _record(signatures: list[Signature]) -> Builder:
    asset = Asset(
        id="asset-nonce-test",
        asset_type="btc.account",
        locator="btc://fixture.invalid:443",
        display_name="synthetic address",
    )
    builder = Builder(asset, "btc")
    record_bitcoin_chain(builder, ChainFacts(reachable=True, signatures=signatures), "p2pkh")
    return builder


@pytest.mark.parametrize("other_txid", ["tx-first", "tx-rebroadcast"])
def test_duplicate_signature_is_not_a_nonce_reuse_candidate(other_txid: str) -> None:
    builder = _record(
        [Signature("tx-first", "ab" * 32, "cd" * 32), Signature(other_txid, "ab" * 32, "cd" * 32)]
    )
    finding = next(item for item in builder.findings if item.finding_type == "nonce.reuse")
    assert finding.title == "nonce.reuse: no repeated r in 1 distinct signature record(s)"
    assert finding.readiness == Readiness.UNKNOWN
    assert finding.severity == Severity.INFO


@pytest.mark.parametrize("r_value", ["01", "abcdef01", "ab" * 32])
def test_r_size_does_not_establish_nonce_entropy(r_value: str) -> None:
    builder = _record([Signature("tx-first", r_value, "cd" * 32)])
    assert not any(item.finding_type == "nonce.low_entropy" for item in builder.findings)
    assert not any(item.readiness == Readiness.CLASSICALLY_WEAK for item in builder.findings)


def test_distinct_signatures_sharing_r_remain_an_unverified_observation() -> None:
    builder = _record(
        [Signature("tx-first", "ab" * 32, "cd" * 32), Signature("tx-second", "ab" * 32, "ef" * 32)]
    )
    finding = next(item for item in builder.findings if item.finding_type == "nonce.reuse")
    assert "unverified" in finding.title
    assert finding.severity == Severity.INFO
    assert finding.readiness == Readiness.UNKNOWN
    assert "not proof of nonce reuse or private-key recoverability" in finding.description
    assert "signer identity and signed message hashes were not verified" in finding.description
    evidence = next(item for item in builder.evidence if item.id in finding.evidence_ids)
    assert evidence.observation_type == ObservationType.OBSERVED


def test_no_signatures_remains_not_tested() -> None:
    builder = _record([])
    finding = next(item for item in builder.findings if item.finding_type == "nonce.reuse")
    assert finding.title == "nonce.reuse: not tested"
    evidence = next(item for item in builder.evidence if item.id in finding.evidence_ids)
    assert evidence.observation_type == ObservationType.NOT_TESTABLE
