# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Read process-environment policy at the CLI boundary."""

from __future__ import annotations

import os
from typing import TYPE_CHECKING, Callable, TypeVar

from qureddy.cli._errors import EXIT_USAGE, _fail
from qureddy.core.errors import TargetParseError

if TYPE_CHECKING:
    from qureddy.core.models import ScanTarget

_T = TypeVar("_T", bound="ScanTarget")


def block_internal_targets() -> bool:
    """Return whether embedders opted into rejecting internal target addresses."""
    return os.environ.get("QUREDDY_BLOCK_INTERNAL_TARGETS", "").strip().lower() not in (
        "",
        "0",
        "false",
        "no",
    )


def parse_target_or_fail(parser: Callable[..., _T], target: str, **kwargs: object) -> _T:
    """Parse a CLI target with the given parser; exit 4 on parse error.

    Wraps the standard pattern of calling a target parser and converting
    TargetParseError to a usage exit.
    """
    try:
        return parser(target, block_internal=block_internal_targets(), **kwargs)
    except TargetParseError as exc:
        _fail(f"invalid target: {exc}", EXIT_USAGE)
