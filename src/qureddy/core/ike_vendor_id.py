# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Privacy limits for IKE Vendor ID metadata retained per reply (#563).

The parser counts body octets. The persisted model enforces the same limits
when replaying a report, without coercing a digit-only hex string to a size.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Annotated

from pydantic import Field

from qureddy.core.ike import observed_ike
from qureddy.core.vocabulary import IkeExchangeMode, IkeProbeState

if TYPE_CHECKING:
    from qureddy.core.models import Evidence

MAX_IKE_VENDOR_IDS = 32
MAX_IKE_VENDOR_ID_OCTETS = 256
IkeVendorIdLength = Annotated[int, Field(strict=True, ge=1, le=MAX_IKE_VENDOR_ID_OCTETS)]

# The tool emits one field per line. Discard annotations, including malformed
# or truncated ones, even when the associated probe failed.
_VENDOR_FIELD = re.compile(r"\b(?:VID|vendor_id)[ \t]*=[^\r\n]*", re.IGNORECASE | re.ASCII)


def redact_vendor_ids(text: str) -> str:
    """Remove peer-chosen fields before hashing, clipping or retaining any stream."""
    return _VENDOR_FIELD.sub("VID=[redacted]", text)


def _has_response(row: Evidence) -> bool:
    """A mode label alone cannot associate retained lengths with a successful attempt."""
    mode, transport = row.ike_exchange_mode, row.transport
    if mode is None or transport is None:
        return False
    version = "IKEv2" if mode is IkeExchangeMode.IKEV2 else "IKEv1"
    return all(
        (
            observed_ike(row),
            row.evidence_type == "ike.mode.responded",
            row.probe_state in (IkeProbeState.OFFERED, IkeProbeState.NEGOTIATED),
            row.return_code == 0,
            row.protocol_version == version,
            row.probe_identity == f"{row.source}:{mode.value}:{transport.value}",
        )
    )


def _matches_attempt(row: Evidence) -> bool:
    """Check the probe that supplied the metadata when reloading an untrusted report."""
    probe = row.probe_result
    return (
        probe is not None
        and probe.return_code == 0
        and probe.failure_category is None
        and probe.attempt_number == row.attempt_number
    )


def validate_vendor_id_retention(row: Evidence) -> None:
    """Reject conflicting metadata and raw diagnostic fields before any renderer sees them."""
    if row.ike_vendor_id_lengths and not (_has_response(row) and _matches_attempt(row)):
        raise ValueError("Vendor ID lengths require a matching IKE mode response")
    if row.protocol != "ike":
        return
    fields = row.notes
    if probe := row.probe_result:
        fields = (*fields, probe.stdout_excerpt, probe.stderr_excerpt, probe.parser_input)
    # An excerpt may end inside the placeholder. A raw hex digit after
    # the equals sign or any trailing annotation breaks this prefix test.
    if any(not redact_vendor_ids(field).startswith(field) for field in fields):
        raise ValueError("Unredacted IKE Vendor ID field")
