# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: Apache-2.0
"""Unavailable history must not turn an address summary into negative evidence.

Synthetic provider data -> chain facts -> canonical findings and evidence.
These fixtures never query a blockchain provider or use a real wallet.
"""

from __future__ import annotations

import pytest

from qureddy.core.models import Asset
from qureddy.core.vocabulary import ObservationType
from qureddy.scanners.wallet.bitcoin_records import record_bitcoin_chain
from qureddy.scanners.wallet.indexer import ChainFacts, _add_transactions
from qureddy.scanners.wallet.record import NOT_TESTED, Builder


def _record(facts: ChainFacts) -> Builder:
    asset = Asset(
        id="asset-history-test",
        asset_type="btc.account",
        locator="btc://fixture.invalid:443",
        display_name="synthetic address",
    )
    builder = Builder(asset, "btc")
    record_bitcoin_chain(builder, facts, "p2pkh")
    return builder


@pytest.mark.parametrize("spent", [0, 1])
def test_missing_history_preserves_summary_without_publication_claim(spent: int) -> None:
    facts = ChainFacts(
        reachable=True, tx_count=5, funded_txo_count=2, spent_txo_count=spent, balance_satoshi=9
    )
    _add_transactions(facts, None, "synthetic-address")
    builder = _record(facts)
    findings = {item.finding_type: item for item in builder.findings}
    evidence = {item.evidence_type: item for item in builder.evidence}

    assert findings["balance"].title == "balance: 0.00000009 BTC"
    assert evidence["balance"].observation_type == ObservationType.OBSERVED
    for name in ["key.published", "pubkeys.recovered", "signatures.examined", "nonce.reuse"]:
        assert findings[name].title == f"{name}: {NOT_TESTED}"
        assert evidence[name].observation_type == ObservationType.NOT_TESTABLE


@pytest.mark.parametrize("payload", [None, {"error": "unavailable"}, "invalid-page"])
def test_missing_history_marks_coverage_incomplete_even_for_zero_summary(payload: object) -> None:
    facts = ChainFacts(reachable=True)
    _add_transactions(facts, payload, "synthetic-address")
    builder = _record(facts)

    assert facts.truncated
    coverage = next(item for item in builder.findings if item.finding_type == "scan.coverage")
    assert "unavailable" in coverage.description
    assert NOT_TESTED in coverage.title


def test_failed_history_does_not_report_zero_examined_as_observed() -> None:
    facts = ChainFacts(reachable=True, tx_count=5)
    _add_transactions(facts, None, "synthetic-address")
    builder = _record(facts)

    history_fields = [
        "transactions.examined",
        "transactions.confirmed",
        "transactions.mempool",
        "inputs.from_this_address",
        "outputs.spent",
        "outputs.funded",
    ]
    evidence = {item.evidence_type: item for item in builder.evidence}
    for name in history_fields[:4]:
        assert evidence[name].observation_type == ObservationType.NOT_TESTABLE
    for name in history_fields[4:]:
        assert evidence[name].observation_type == ObservationType.OBSERVED


def test_empty_but_available_history_retains_normal_zero_counts() -> None:
    facts = ChainFacts(reachable=True)
    _add_transactions(facts, [], "synthetic-address")
    builder = _record(facts)
    evidence = {item.evidence_type: item for item in builder.evidence}

    assert not facts.error
    assert not facts.truncated
    assert evidence["transactions.examined"].observation_type == ObservationType.OBSERVED


def test_available_first_page_still_reports_truncation() -> None:
    facts = ChainFacts(reachable=True, tx_count=5)
    _add_transactions(facts, [], "synthetic-address")
    builder = _record(facts)
    coverage = next(item for item in builder.findings if item.finding_type == "scan.coverage")

    assert facts.truncated
    assert "0 of 5 transactions" in coverage.title
