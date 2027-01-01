# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Validate the Esplora fields used for Bitcoin and Litecoin accounts.

    decoded JSON -> summary statistics -> bounded confirmed balance
                 -> transaction page   -> validate every row before recording any
                 -> invalid field      -> field path for the not-tested evidence

The HTTP transcript remains independent of validation. See the address and
transaction formats in https://github.com/Blockstream/esplora/blob/master/API.md.
"""

from __future__ import annotations

from qureddy.core.errors import QureddyError

# Apply MAX_MONEY to the net balance. A coin can pass through an address
# repeatedly, so cumulative funding and spending can exceed this limit.
# https://github.com/bitcoin/bitcoin/blob/master/src/consensus/amount.h
# https://github.com/litecoin-project/litecoin/blob/master/src/consensus/amount.h
_MAX_COINS = {"bitcoin": 21_000_000, "litecoin": 84_000_000}
UNITS_PER_COIN = 100_000_000
# The Esplora backend stores cumulative amounts as u64 and counts as usize.
# https://github.com/Blockstream/electrs/blob/new-index/src/new_index/schema.rs
_MAX_STAT = (1 << 64) - 1
_STAT_FIELDS = (
    "tx_count",
    "funded_txo_count",
    "spent_txo_count",
    "funded_txo_sum",
    "spent_txo_sum",
)


class InvalidEsploraResponse(QureddyError):
    """The response cannot support an account observation."""


def _statistic(section: str, stats: object, name: str) -> int:
    if not isinstance(stats, dict):
        raise InvalidEsploraResponse(f"{section} must be an object")
    value = stats.get(name)
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= _MAX_STAT:
        raise InvalidEsploraResponse(f"{section}.{name} must be an unsigned 64-bit integer")
    return value


def _confirmed_balance(stats: dict[str, int], chain: str) -> int:
    """Apply the chain limit to the confirmed balance, excluding pending transactions."""
    balance = stats["funded_txo_sum"] - stats["spent_txo_sum"]
    if balance < 0:
        raise InvalidEsploraResponse("chain_stats.spent_txo_sum exceeds funded_txo_sum")
    limit = _MAX_COINS.get(chain)
    if limit is None:
        raise InvalidEsploraResponse("no monetary limit for this chain")
    if balance > limit * UNITS_PER_COIN:
        raise InvalidEsploraResponse(f"chain_stats balance exceeds the {chain} monetary limit")
    return balance


def address_statistics(summary: dict[str, object], chain: str) -> tuple[dict[str, int], int, int]:
    """Return confirmed statistics, total transaction count and confirmed balance."""
    confirmed = summary.get("chain_stats")
    stats = {name: _statistic("chain_stats", confirmed, name) for name in _STAT_FIELDS}
    balance = _confirmed_balance(stats, chain)
    if stats["spent_txo_count"] > stats["funded_txo_count"]:
        raise InvalidEsploraResponse("chain_stats.spent_txo_count exceeds funded_txo_count")
    if stats["tx_count"] > stats["funded_txo_count"] + stats["spent_txo_count"]:
        raise InvalidEsploraResponse("chain_stats.tx_count exceeds the number of outputs involved")
    pending = _statistic("mempool_stats", summary.get("mempool_stats"), "tx_count")
    return stats, stats["tx_count"] + pending, balance


def _validate_output(output: object, path: str) -> None:
    if not isinstance(output, dict):
        raise InvalidEsploraResponse(f"{path} must be an object")
    address = output.get("scriptpubkey_address")
    if address is not None and not isinstance(address, str):
        raise InvalidEsploraResponse(f"{path}.scriptpubkey_address must be a string or null")
    if not isinstance(output.get("scriptpubkey_type", ""), str):
        raise InvalidEsploraResponse(f"{path}.scriptpubkey_type must be a string")


def _validate_input(item: object, path: str) -> None:
    if not isinstance(item, dict):
        raise InvalidEsploraResponse(f"{path} must be an object")
    # A coinbase input has no previous output.
    if (previous := item.get("prevout")) is not None:
        _validate_output(previous, f"{path}.prevout")
    if not isinstance(item.get("scriptsig", ""), str):
        raise InvalidEsploraResponse(f"{path}.scriptsig must be a string")
    witness = item.get("witness", [])
    if not isinstance(witness, list) or not all(isinstance(part, str) for part in witness):
        raise InvalidEsploraResponse(f"{path}.witness must be an array of strings")


def validate_page(transactions: list[object]) -> None:
    """Reject a malformed page before a prefix can become a measured count."""
    for index, transaction in enumerate(transactions):
        path = f"txs[{index}]"
        if not isinstance(transaction, dict):
            raise InvalidEsploraResponse(f"{path} must be an object")
        if not isinstance(transaction.get("txid", ""), str):
            raise InvalidEsploraResponse(f"{path}.txid must be a string")
        status = transaction.get("status", {})
        if not isinstance(status, dict) or not isinstance(status.get("confirmed", False), bool):
            raise InvalidEsploraResponse(f"{path}.status.confirmed must be a boolean")
        for field, validate in (("vin", _validate_input), ("vout", _validate_output)):
            entries = transaction.get(field)
            if not isinstance(entries, list):
                raise InvalidEsploraResponse(f"{path}.{field} must be an array")
            for position, item in enumerate(entries):
                validate(item, f"{path}.{field}[{position}]")
