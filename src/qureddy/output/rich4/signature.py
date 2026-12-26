# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Canonical signature observations → inline risk and optional method table.

One distinct observation → retain the assessment's wording beside the grade.
Several → show the leading risk and keep each role, method and basis visible.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from rich import box
from rich.table import Table
from rich.text import Text

from qureddy.core.signature_exposure import distinct_methods, signature_headline

if TYPE_CHECKING:
    from qureddy.core.signature_exposure import SignatureExposure


_STYLE = {"classical": "bold yellow", "unknown": "dim", "post_quantum": "green"}


def signature_assessment(
    observations: tuple[SignatureExposure, ...],
) -> tuple[Text | None, Table | None]:
    """Merge observations across sources only when every displayed property agrees."""
    if not observations:
        return None, None
    ordered = distinct_methods(observations)
    headline = Text(signature_headline(ordered), style=_STYLE[ordered[0].status])
    return headline, _signature_table(ordered) if len(ordered) > 1 else None


def _signature_table(rows: tuple[SignatureExposure, ...]) -> Table:
    """Keep an offer or declaration distinct from an observed or verified signature."""
    table = Table(
        title="Signature methods",
        title_style="bold cyan",
        header_style="bold cyan",
        box=box.SIMPLE_HEAD,
        pad_edge=False,
    )
    table.add_column("Role", overflow="fold")
    table.add_column("Method", overflow="fold")
    table.add_column("Basis", no_wrap=True)
    table.add_column("Future forgery risk", no_wrap=True)
    for row in rows:
        method = row.algorithm
        if row.key_bits is not None:
            method += f" ({row.key_bits} bits)"
        table.add_row(Text(row.role_label), Text(method), Text(row.basis), _risk_label(row))
    return table


def _risk_label(row: SignatureExposure) -> Text:
    """An unconfirmed use warrants a conditional warning, even for a known algorithm."""
    if row.status == "classical":
        label = "At risk" if row.basis in {"observed", "verified"} else "At risk if used"
    else:
        label = "Post-quantum" if row.status == "post_quantum" else "Unknown"
    return Text(label, style=_STYLE[row.status])
