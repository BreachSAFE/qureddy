# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Build Esplora replies for the loopback wallet tests."""

from __future__ import annotations


def address_summary(**overrides: object) -> dict[str, object]:
    """Report one funded output, with explicit zero values for unspent activity."""
    return {
        "chain_stats": {
            "tx_count": 1,
            "funded_txo_count": 1,
            "funded_txo_sum": 9,
            "spent_txo_count": 0,
            "spent_txo_sum": 0,
            **overrides,
        },
        "mempool_stats": {"tx_count": 0},
    }
