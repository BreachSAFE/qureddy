# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Check Esplora replies before the wallet indexer turns them into observations.

Validate the fields the scanner reads, accepting unrelated extensions. Preserve
the original HTTP body separately so a rejected reply remains inspectable.
"""

from __future__ import annotations

from typing import Annotated, NotRequired, TypedDict

from pydantic import FailFast, Field, TypeAdapter, ValidationError

# Bitcoin Core src/consensus/amount.h and Litecoin Core src/amount.h define
# MAX_MONEY for each chain. Gross funding may exceed it when funds circulate.
UNITS_PER_COIN = 100_000_000
_BITCOIN_LIMIT = 21_000_000 * UNITS_PER_COIN
_LITECOIN_LIMIT = 84_000_000 * UNITS_PER_COIN

# Esplora's electrs ScriptStats uses unsigned sums and counters.
_Unsigned = Annotated[int, Field(ge=0, le=2**64 - 1)]


class _EsploraCounts(TypedDict):
    """Read only the transaction count from unconfirmed history."""

    tx_count: _Unsigned


class _EsploraConfirmed(_EsploraCounts):
    """Read confirmed input and output counts and sums in base units."""

    funded_txo_count: _Unsigned
    funded_txo_sum: _Unsigned
    spent_txo_count: _Unsigned
    spent_txo_sum: _Unsigned


class EsploraSummary(TypedDict):
    """Keep confirmed and pending activity separate."""

    chain_stats: _EsploraConfirmed
    mempool_stats: _EsploraCounts


class _EsploraOutput(TypedDict, total=False):
    """Some output scripts have no associated address."""

    scriptpubkey_address: str | None
    scriptpubkey_type: str


class _EsploraInput(TypedDict, total=False):
    """Coinbase inputs have no previous output. Witnesses are optional."""

    prevout: _EsploraOutput | None
    witness: Annotated[list[str], FailFast()]
    scriptsig: str


class _EsploraStatus(TypedDict):
    """Require a boolean whenever the indexer reports confirmation status."""

    confirmed: bool


class _EsploraTransaction(TypedDict):
    """Restrict all paths used in the transaction walk to their wire types."""

    txid: str
    vin: Annotated[list[_EsploraInput], FailFast()]
    vout: Annotated[list[_EsploraOutput], FailFast()]
    status: NotRequired[_EsploraStatus]


_SUMMARY = TypeAdapter(EsploraSummary)
_PAGE = TypeAdapter(Annotated[list[_EsploraTransaction], FailFast()])


def _diagnosis(error: ValidationError) -> str:
    """Name the invalid field without copying remote contents into finding text."""
    # Prefer a malformed value over a sibling field the response omitted.
    issues = error.errors(include_input=False, include_url=False)
    first = next((issue for issue in issues if issue["type"] != "missing"), issues[0])
    path = ".".join(map(str, first["loc"]))
    return f"invalid Esplora field {path} ({first['msg']})"


def balance_satoshi(summary: EsploraSummary) -> int:
    """Return confirmed net funds in the chain's smallest unit."""
    stats = summary["chain_stats"]
    return stats["funded_txo_sum"] - stats["spent_txo_sum"]


def parse_summary(value: object, chain: str) -> EsploraSummary | str:
    """Return the validated summary or an explanation of the inconsistent data."""
    if not isinstance(value, dict) or "chain_stats" not in value:
        return "the indexer returned no address summary"
    try:
        summary = _SUMMARY.validate_python(value, strict=True)
    except ValidationError as exc:
        return _diagnosis(exc)
    stats = summary["chain_stats"]
    if stats["spent_txo_count"] > stats["funded_txo_count"]:
        return "chain_stats.spent_txo_count exceeds funded_txo_count"
    # Each transaction touching this address funds or spends at least one output.
    if stats["tx_count"] > stats["funded_txo_count"] + stats["spent_txo_count"]:
        return "chain_stats.tx_count exceeds the combined funded and spent output counts"
    limit = _LITECOIN_LIMIT if chain == "litecoin" else _BITCOIN_LIMIT
    if not 0 <= balance_satoshi(summary) <= limit:
        return f"Esplora balance falls outside the {chain} money range"
    return summary


def page_error(transactions: list[object]) -> str | None:
    """Check the entire page before any counters or observations can change."""
    try:
        _PAGE.validate_python(transactions, strict=True)
    except ValidationError as exc:
        return f"transaction page rejected. {_diagnosis(exc)}"
    return None
