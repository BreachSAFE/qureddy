# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Verify exit status, offline evidence and HTTP transcripts through the wallet CLI."""

from __future__ import annotations

import os
import socket
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

import pytest

from qureddy.core.models import ScanResult
from qureddy.core.vocabulary import FailureCategory
from qureddy.scanners.wallet.indexer import ChainFacts, HttpExchange
from qureddy.scanners.wallet.profiles import PROFILES
from qureddy.scanners.wallet.scanner import _lookup_failure
from tests.test_wallet_http_branches import _address_summary, _endpoint, _Reply, _reply

_ADDRESSES = {p.chain: p.address for p in PROFILES if p.key in {"btc-genesis", "ltc-genesis"}}
_ADDRESSES["ethereum"] = "0x" + "0" * 40
_CHAINS = ("bitcoin", "litecoin", "ethereum")


def _run_wallet(chain: str, url: str, exit_code: int) -> ScanResult:
    """Run the actual entry point with both network lanes restricted to loopback."""
    env = dict(os.environ, QUREDDY_ESPLORA_URL=url, QUREDDY_ETH_RPC=url, NO_PROXY="127.0.0.1")
    result = subprocess.run(  # noqa: S603 - use the active interpreter and fixed command.
        [
            sys.executable,
            "-m",
            "qureddy",
            "scan",
            "wallet",
            _ADDRESSES[chain],
            "--type",
            chain,
            "--format",
            "json",
        ],
        capture_output=True,
        text=True,
        timeout=35,
        env=env,
        check=False,
    )
    assert "Traceback" not in result.stderr
    assert result.returncode == exit_code, result.stderr
    scan = ScanResult.model_validate_json(result.stdout)
    assert any(
        e.evidence_type == "address.encoding" and e.source == "offline" for e in scan.evidence
    )
    return scan


def _check_failure(result: ScanResult, expected: str, error: str) -> None:
    """Match the process outcome to the machine status, transcript and missing balance."""
    assert result.scan.status == expected
    assert result.summary.failure_category == expected
    (attempt,) = (e for e in result.evidence if e.evidence_type == "wallet.http")
    assert attempt.probe_result is not None
    assert error in attempt.probe_result.stderr_excerpt
    balance = next(e for e in result.evidence if e.evidence_type == "balance")
    assert balance.observation_type == "not_testable"


@pytest.mark.parametrize("chain", _CHAINS)
def test_successful_wallet_lookup(chain: str) -> None:
    replies = (
        (_reply({"result": "0x"}), _reply({"result": "0x0"}), _reply({"result": "0x0"}))
        if chain == "ethereum"
        else (_reply(_address_summary()), _reply([]))
    )
    with _endpoint(*replies) as base:
        result = _run_wallet(chain, base, 0)
    assert result.scan.status == "completed"
    assert result.summary.failure_category is None
    assert any(
        e.evidence_type == "balance" and e.observation_type == "observed" for e in result.evidence
    )


@pytest.mark.parametrize("chain", _CHAINS)
def test_failed_http_lookup(chain: str) -> None:
    with _endpoint(_Reply(503, b"service unavailable")) as base:
        result = _run_wallet(chain, base, 2)
    _check_failure(result, "target_scan_failed", "HTTP 503")


@pytest.mark.parametrize("chain", _CHAINS)
def test_refused_wallet_connection(chain: str) -> None:
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    result = _run_wallet(chain, f"http://127.0.0.1:{port}", 2)
    _check_failure(result, "target_connect_failed", "URLError")


def test_wallet_read_timeouts() -> None:
    """Let all three clients hit their production timeout concurrently."""
    with _endpoint(*(_Reply(0, None) for _ in _CHAINS)) as base, ThreadPoolExecutor() as pool:
        requests = [pool.submit(_run_wallet, chain, base, 2) for chain in _CHAINS]
        for request in requests:
            _check_failure(request.result(), "target_connect_failed", "timed out")


def test_missing_ethereum_balance_preserves_known_account_facts() -> None:
    with _endpoint(_reply({"result": "0x"}), _reply({"result": "0x1"}), _reply({})) as base:
        result = _run_wallet("ethereum", base, 0)
    assert result.scan.status == "completed"
    assert any(f.title == "account.nonce: 1" for f in result.findings)
    assert any(f.title == "balance: not tested" for f in result.findings)


def test_offline_and_fallback_facts_are_distinct_from_an_exhausted_lookup() -> None:
    """A retry that yields usable facts supersedes earlier connection failures."""
    refused = HttpExchange("GET", "http://127.0.0.1", error="connection refused")
    down = HttpExchange("GET", "http://127.0.0.1", status=503)
    ok = HttpExchange("GET", "http://127.0.0.1", status=200)
    assert _lookup_failure(ChainFacts()) is None
    assert _lookup_failure(ChainFacts(exchanges=[refused])) == FailureCategory.TARGET_CONNECT_FAILED
    assert (
        _lookup_failure(ChainFacts(exchanges=[down, refused])) == FailureCategory.TARGET_SCAN_FAILED
    )
    assert _lookup_failure(ChainFacts(reachable=True, exchanges=[refused, ok])) is None
