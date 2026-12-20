# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Exercise invalid Esplora responses through a loopback server and the wallet CLI."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

import pytest
from typer.testing import CliRunner

from qureddy.cli.main import app
from qureddy.core.models import ScanResult
from qureddy.scanners.wallet import indexer
from qureddy.scanners.wallet.profiles import PROFILES
from tests.test_wallet_http_branches import _endpoint, _reply
from tests.wallet_fixtures import address_summary

if TYPE_CHECKING:
    from qureddy.core.models import Finding

_BTC = next(p.address for p in PROFILES if p.key == "btc-genesis")
_LTC = next(p.address for p in PROFILES if p.key == "ltc-genesis")


def _scan(summary: object, page: object, *, address: str = _BTC) -> ScanResult:
    """Keep every attempted exchange and compare its transcript with the served value."""
    with _endpoint(_reply(summary), _reply(page)) as url:
        run = CliRunner().invoke(
            app,
            ["scan", "wallet", address, "--format", "json"],
            env={indexer.ESPLORA_URL_ENV: url, "NO_PROXY": "127.0.0.1"},
        )
    assert run.exit_code in {0, 2}, run.exception
    assert "Traceback" not in run.stderr
    result = ScanResult.model_validate_json(run.stdout)
    exchanges = [e for e in result.evidence if e.evidence_type == "wallet.http"]
    assert (run.exit_code == 0) == (result.scan.status == "completed")
    expected = (
        (summary,) if _row(result, "balance").title == "balance: not tested" else (summary, page)
    )
    assert len(exchanges) == len(expected)
    for exchange, body in zip(exchanges, expected, strict=True):
        probe = exchange.probe_result
        assert probe is not None
        assert probe.return_code == 200
        payload = "\n".join(
            line[2:] for line in probe.stdout_excerpt.splitlines() if line.startswith("| ")
        )
        assert json.loads(payload) == body
    return result


def _row(scan: ScanResult, name: str) -> Finding:
    return next(finding for finding in scan.findings if finding.finding_type == name)


def _unavailable(scan: ScanResult, name: str, reason: str) -> None:
    """Check the displayed value, evidence type and field-level diagnosis together."""
    row = _row(scan, name)
    assert row.title == f"{name}: not tested"
    assert reason in row.description
    record = next(e for e in scan.evidence if e.id == row.evidence_ids[0])
    assert record.observation_type == "not_testable"
    assert _row(scan, "script.type").title == "script.type: p2pkh"


@pytest.mark.parametrize("value", ["lots", "1", None, [], {}, True, 1.2, -1, 10**18])
def test_corrupt_transaction_count_is_not_an_account_fact(value: object) -> None:
    result = _scan(address_summary(tx_count=value), [])
    _unavailable(result, "balance", "chain_stats.tx_count")


@pytest.mark.parametrize(
    ("summary", "reason"),
    [
        ({"chain_stats": None}, "chain_stats"),
        ({"chain_stats": []}, "chain_stats"),
        ({"chain_stats": {}}, "chain_stats"),
        ({**address_summary(), "mempool_stats": {"tx_count": "1"}}, "mempool_stats.tx_count"),
        (address_summary(funded_txo_count=True), "funded_txo_count"),
        (address_summary(spent_txo_count=2), "spent_txo_count"),
        (address_summary(funded_txo_sum=-1), "funded_txo_sum"),
        (address_summary(spent_txo_sum=20), "balance"),
        (address_summary(funded_txo_sum=10**30), "funded_txo_sum"),
    ],
)
def test_malformed_esplora_summary_stays_in_probe_only(summary: object, reason: str) -> None:
    result = _scan(summary, [])
    _unavailable(result, "balance", reason)
    assert not any(
        f.finding_type == "outputs.funded" and "not tested" not in f.title for f in result.findings
    )


def _tx(**fields: object) -> dict[str, object]:
    return {"txid": "tx", "status": {"confirmed": True}, "vin": [], "vout": [], **fields}


def _input(**fields: object) -> dict[str, object]:
    return _tx(vin=[{"prevout": {"scriptpubkey_address": _BTC}, **fields}])


@pytest.mark.parametrize(
    ("entry", "field"),
    [
        ("transaction", "transaction"),
        ({"vin": [{"witness": [2]}]}, "witness"),
        (_tx(vin="string"), "vin"),
        (_tx(vin=[None]), "vin"),
        (_tx(vout={}), "vout"),
        (_tx(vout=[{"scriptpubkey_type": [], "scriptpubkey_address": _BTC}]), "scriptpubkey_type"),
        (_tx(status="string"), "status"),
        (_tx(status={"confirmed": "false"}), "confirmed"),
        (_tx(txid=[]), "txid"),
        (_input(prevout="string"), "prevout"),
        (_input(witness=[["nested"]]), "witness"),
        (_input(witness=[5]), "witness"),
        (_input(witness="str"), "witness"),
        (_input(scriptsig=[0]), "scriptsig"),
    ],
)
def test_malformed_page_preserves_summary_without_publishing_page_counts(
    entry: object, field: str
) -> None:
    result = _scan(address_summary(), [_tx(), entry])
    assert result.scan.status == "completed"
    assert _row(result, "balance").title == "balance: 0.00000009 BTC"
    for name in ("key.published", "transactions.examined", "pubkeys.recovered", "scan.coverage"):
        _unavailable(result, name, field)


@pytest.mark.parametrize(
    ("address", "maximum", "ticker"), [(_BTC, 21_000_000, "BTC"), (_LTC, 84_000_000, "LTC")]
)
def test_bound_applies_to_net_balance_in_each_chain(
    address: str, maximum: int, ticker: str
) -> None:
    """Repeated deposits may put gross throughput above the maximum valid balance."""
    cap = maximum * 100_000_000
    valid = address_summary(
        funded_txo_sum=cap + 3, spent_txo_sum=4, spent_txo_count=1, funded_txo_count=2
    )
    scan = _scan(valid, [_tx(vin=[{"prevout": None}])], address=address)
    assert _row(scan, "balance").title == f"balance: {maximum - 1}.99999999 {ticker}"
    assert _row(scan, "transactions.confirmed").title == "transactions.confirmed: 1"
    exact = _scan(address_summary(funded_txo_sum=cap), [], address=address)
    assert _row(exact, "balance").title == f"balance: {maximum}.00000000 {ticker}"
    over = _scan(address_summary(funded_txo_sum=cap + 1), [], address=address)
    _unavailable(over, "balance", "balance")
