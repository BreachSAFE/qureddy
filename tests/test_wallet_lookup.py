# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Wallet CLI failure and partial-result contracts for #1010, #1011 and #1453.

    loopback replies or controlled transport errors -> wallet CLI
        -> exit status + JSON summary + offline facts + bounded HTTP transcript

Synthetic replies make impossible balances and invalid field types repeatable.
"""

from __future__ import annotations

import urllib.request
from typing import TYPE_CHECKING

import pytest
from typer.testing import CliRunner

from qureddy.cli import app
from qureddy.core.models import ScanResult
from qureddy.core.vocabulary import FailureCategory, ObservationType
from qureddy.scanners.wallet import ethereum, indexer
from tests.test_wallet_http_branches import _address_summary, _endpoint, _reply

if TYPE_CHECKING:
    from qureddy.core.models import Finding

_BITCOIN = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"
_LITECOIN = "Ler4HNAEfwYhBmGXcFP2Po1NpRUEiK8km2"
_ETHEREUM = "0x" + "0" * 40
_MIXED = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"
_ACCOUNTS = (("bitcoin", _BITCOIN), ("litecoin", _LITECOIN), ("ethereum", _ETHEREUM))


@pytest.fixture(autouse=True)
def _isolate_lookup(monkeypatch: pytest.MonkeyPatch) -> None:
    # The independent certificate probe does not decide chain lookup success.
    monkeypatch.setattr(
        "qureddy.scanners.wallet.scanner.record_indexer_certificate", lambda *_: None
    )
    monkeypatch.setenv("no_proxy", "127.0.0.1")


def _scan(
    chain: str, address: str, base: str, failure: FailureCategory | None = None
) -> ScanResult:
    setting = ethereum.ETH_RPC_ENV if chain == "ethereum" else indexer.ESPLORA_URL_ENV
    result = CliRunner().invoke(
        app,
        ["scan", "wallet", address, "--type", chain, "--format", "json"],
        env={setting: base},
    )
    assert result.exit_code == (2 if failure else 0), result.exception
    assert "Traceback" not in result.stderr
    document = ScanResult.model_validate_json(result.stdout)
    assert document.scan.status == (failure.value if failure else "completed")
    assert document.summary.failure_category is failure
    assert any(
        e.source == "offline" and e.evidence_type == "address.encoding" for e in document.evidence
    )
    return document


def _finding(document: ScanResult, name: str) -> Finding:
    return next(f for f in document.findings if f.finding_type == name)


def _not_tested(document: ScanResult, name: str) -> str:
    finding = _finding(document, name)
    assert finding.title == f"{name}: not tested"
    evidence = next(e for e in document.evidence if e.id == finding.evidence_ids[0])
    assert evidence.observation_type is ObservationType.NOT_TESTABLE
    return finding.description


def _transcript(document: ScanResult) -> str:
    return "\n".join(
        e.probe_result.stdout_excerpt
        for e in document.evidence
        if e.evidence_type == "wallet.http" and e.probe_result is not None
    )


@pytest.mark.parametrize(("chain", "address"), _ACCOUNTS)
def test_complete_lookup_records_a_measured_balance(chain: str, address: str) -> None:
    if chain == "ethereum":
        replies = tuple(_reply({"result": value}) for value in ("0x", "0x0", "0x0"))
    else:
        replies = (_reply(_address_summary()), _reply([]))
    with _endpoint(*replies) as base:
        document = _scan(chain, address, base)
    assert "HTTP/1.1 200" in _transcript(document)
    assert "not tested" not in _finding(document, "balance").title


@pytest.mark.parametrize(("chain", "address"), _ACCOUNTS)
def test_http_failure_preserves_the_exchange_and_offline_facts(chain: str, address: str) -> None:
    with _endpoint(_reply({}, status=503)) as base:
        document = _scan(chain, address, base, FailureCategory.TARGET_SCAN_FAILED)
    assert "HTTP 503" in _transcript(document)
    _not_tested(document, "balance")


@pytest.mark.parametrize("status", [503, 200])
def test_success_after_an_unusable_indexer_retains_both_attempts(
    monkeypatch: pytest.MonkeyPatch,
    status: int,
) -> None:
    bad = _reply({"chain_stats": None}, status=status)
    with _endpoint(bad, _reply(_address_summary()), _reply([])) as base:
        monkeypatch.setattr(indexer, "bases", lambda _chain: (base, base))
        document = _scan("bitcoin", _BITCOIN, base)
    transcript = _transcript(document)
    assert ("HTTP 503" if status == 503 else '"chain_stats": null') in transcript
    assert transcript.count("HTTP/1.1 200") == (2 if status == 503 else 3)
    assert _finding(document, "balance").title == "balance: 0.00000009 BTC"


def test_intentional_skip_without_http_attempts_is_not_a_connection_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The CLI has no offline flag. Exercise the no-attempt result at the provider boundary.
    skipped = indexer.ChainFacts(error="lookup skipped")
    monkeypatch.setattr(indexer, "fetch", lambda *args, **kwargs: skipped)
    document = _scan("bitcoin", _BITCOIN, "http://127.0.0.1")
    assert not _transcript(document)
    assert "skipped" in _not_tested(document, "balance")


@pytest.mark.parametrize(("chain", "address"), _ACCOUNTS)
@pytest.mark.parametrize("error", [ConnectionRefusedError, TimeoutError])
def test_connection_failure_preserves_the_attempt_and_offline_facts(
    monkeypatch: pytest.MonkeyPatch, chain: str, address: str, error: type[OSError]
) -> None:
    # Inject socket outcomes at the stdlib boundary to avoid port races and sleeps.
    def unavailable(request: urllib.request.Request, *, timeout: float) -> None:
        raise error("lookup unavailable")

    monkeypatch.setattr(urllib.request, "urlopen", unavailable)
    document = _scan(chain, address, "http://127.0.0.1", FailureCategory.TARGET_CONNECT_FAILED)
    assert error.__name__ in _transcript(document)
    _not_tested(document, "balance")


@pytest.mark.parametrize("value", ["lots", None, [], {}, True, 1.5, -1, 10**18])
def test_unusable_stats_do_not_become_measurements(value: object) -> None:
    summary = _address_summary()
    summary["chain_stats"]["tx_count"] = value
    with _endpoint(_reply(summary)) as base:
        document = _scan("bitcoin", _BITCOIN, base, FailureCategory.TARGET_SCAN_FAILED)
    assert "chain_stats.tx_count" in _not_tested(document, "balance")
    assert "tx_count" in _transcript(document)


@pytest.mark.parametrize("section", ["chain_stats", "mempool_stats"])
def test_invalid_stats_container_identifies_the_section(section: str) -> None:
    summary = {**_address_summary(), section: None}
    with _endpoint(_reply(summary)) as base:
        document = _scan("bitcoin", _BITCOIN, base, FailureCategory.TARGET_SCAN_FAILED)
    assert section in _not_tested(document, "transactions.examined")


@pytest.mark.parametrize(
    ("transaction", "field"),
    [
        ("bad transaction", "txs[1]"),
        ({"vin": "input", "vout": []}, "vin"),
        ({"vin": [], "vout": [0]}, "vout"),
        ({"status": "confirmed", "vin": [], "vout": []}, "status"),
        ({"vin": [{"prevout": 1}], "vout": []}, "prevout"),
        (
            {"vin": [{"prevout": {"scriptpubkey_address": _BITCOIN}, "witness": [[]]}], "vout": []},
            "witness",
        ),
        (
            {"vin": [{"prevout": {"scriptpubkey_address": _BITCOIN}, "witness": [1]}], "vout": []},
            "witness",
        ),
    ],
)
def test_invalid_transaction_page_preserves_only_the_summary(
    transaction: object, field: str
) -> None:
    page = [{"vin": [], "vout": [], "status": {"confirmed": True}}, transaction]
    with _endpoint(_reply(_address_summary()), _reply(page)) as base:
        document = _scan("bitcoin", _BITCOIN, base)
    assert _finding(document, "balance").title == "balance: 0.00000009 BTC"
    assert field in _not_tested(document, "transactions.examined")
    _not_tested(document, "key.published")
    assert _transcript(document).count("HTTP/1.1 200") == 2


@pytest.mark.parametrize(
    ("chain", "address", "funded", "spent"),
    [
        ("bitcoin", _BITCOIN, 1, 2),
        ("bitcoin", _BITCOIN, 21_000_000 * 10**8 + 1, 0),
        ("bitcoin", _BITCOIN, 10**30, 0),
        ("litecoin", _LITECOIN, 84_000_000 * 10**8 + 1, 0),
    ],
)
def test_impossible_balance_stays_in_the_transcript(
    chain: str, address: str, funded: int, spent: int
) -> None:
    summary = _address_summary()
    summary["chain_stats"].update(funded_txo_sum=funded, spent_txo_sum=spent)
    with _endpoint(_reply(summary)) as base:
        document = _scan(chain, address, base, FailureCategory.TARGET_SCAN_FAILED)
    assert "chain_stats" in _not_tested(document, "balance")
    transcript = _transcript(document)
    assert f'"funded_txo_sum": {funded}' in transcript
    assert f'"spent_txo_sum": {spent}' in transcript


@pytest.mark.parametrize(
    ("chain", "address", "coins", "ticker"),
    [("bitcoin", _BITCOIN, 21_000_000, "BTC"), ("litecoin", _LITECOIN, 84_000_000, "LTC")],
)
def test_limit_applies_to_net_balance_not_lifetime_funding(
    chain: str, address: str, coins: int, ticker: str
) -> None:
    summary = _address_summary()
    summary["chain_stats"].update(
        funded_txo_sum=coins * 10**8 + 1, spent_txo_sum=1, funded_txo_count=2, spent_txo_count=1
    )
    with _endpoint(_reply(summary), _reply([])) as base:
        document = _scan(chain, address, base)
    assert _finding(document, "balance").title == f"balance: {coins}.00000000 {ticker}"


@pytest.mark.parametrize("missing", ["nonce", "balance"])
def test_partial_rpc_lookup_keeps_valid_data_and_marks_missing_rows(missing: str) -> None:
    replies = [_reply({"result": "0x"})]
    if missing == "balance":
        replies.append(_reply({"result": "0x1"}))
    replies.append(_reply({}, status=503))
    with _endpoint(*replies) as base:
        document = _scan("ethereum", _ETHEREUM, base)
    assert _finding(document, "account.kind").title == "account.kind: eoa"
    assert "HTTP 503" in _transcript(document)
    _not_tested(document, "balance")
    if missing == "nonce":
        _not_tested(document, "account.nonce")
        _not_tested(document, "key.published")
    else:
        assert _finding(document, "account.nonce").title == "account.nonce: 1"


def test_missing_nonce_keeps_the_delegate_reported_by_get_code() -> None:
    code = "0xef0100" + _ETHEREUM[2:]
    with _endpoint(_reply({"result": code}), _reply({}, status=503)) as base:
        document = _scan("ethereum", _ETHEREUM, base)
    assert _finding(document, "account.delegate").title == f"account.delegate: {_ETHEREUM}"
    _not_tested(document, "account.nonce")
    _not_tested(document, "balance")


@pytest.mark.parametrize(
    ("supplied", "encoding"),
    [
        (_MIXED, "eip-55"),
        (_MIXED.lower(), "hex"),
        ("0x" + _MIXED[2:].upper(), "hex"),
        (_MIXED.upper(), "hex"),
    ],
)
def test_encoding_describes_the_supplied_case_before_normalization(
    supplied: str, encoding: str
) -> None:
    # Mixed-case example from https://eips.ethereum.org/EIPS/eip-55#test-cases
    with _endpoint(*(_reply({"result": value}) for value in ("0x", "0x0", "0x0"))) as base:
        document = _scan("ethereum", supplied, base)
    assert document.target.subject == _MIXED
    assert _finding(document, "address.encoding").title == f"address.encoding: {encoding}"
