# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Verify original bytes against an explicitly supplied public key, never the network."""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from typing import TYPE_CHECKING

import dkim  # type: ignore[import-untyped]

from qureddy.core.email import DKIMSignature
from qureddy.core.errors import TargetParseError
from qureddy.scanners.email.saved_key import read_key

if TYPE_CHECKING:
    from pathlib import Path

    from qureddy.scanners.email.saved_key import SavedKey


def _exact_identity(fields: dict[bytes, bytes]) -> bool:
    """RFC 6376 §§3.5, 3.6.1. An omitted i= takes the domain from d=."""
    if b"i" not in fields:
        return True
    _, separator, domain = fields[b"i"].rpartition(b"@")
    return bool(separator) and domain.lower() == fields[b"d"].lower()


def _verify_one(raw: bytes, index: int, sig: DKIMSignature, saved: SavedKey) -> DKIMSignature:
    """Keep library logging private. A saved key does not authenticate its publisher."""
    logger = logging.Logger("email.saved_key")
    logger.disabled = True
    now = datetime.now(UTC)
    try:
        verifier = dkim.DKIM(raw, logger=logger)
        passed = verifier.verify(idx=index, dnsfunc=saved.lookup)
        # dkimpy accepts subdomain AUIDs by default. Bind t=s to this signature's
        # own parsed fields, independently of the message's From address.
        if passed and saved.strict_identity:
            passed = _exact_identity(verifier.signature_fields)
    except dkim.ValidationError:
        # Includes body mismatch and signature validity checks. Never guess which failed.
        passed = False
    except (dkim.DKIMException, LookupError, TypeError, ValueError, OverflowError) as exc:
        raise TargetParseError("cannot check the supplied DKIM signature") from exc
    return DKIMSignature.model_validate(
        {
            **sig.model_dump(),
            "public_key": saved.key,
            "verifier": "dkimpy-offline",
            "verified_at": now,
            "verified": passed,
            "reason": None,
        }
    )


def verify_message(
    raw: bytes, signatures: tuple[DKIMSignature, ...], key_file: Path
) -> tuple[DKIMSignature, ...]:
    """Use message order for dkimpy indices, before the inventory sorts by digest."""
    saved = read_key(key_file)
    results = list(signatures)
    matched = False
    for index, sig in enumerate(signatures):
        owner = f"{sig.selector}._domainkey.{sig.domain}".lower()
        if owner == saved.key.owner and sig.signature_algorithm == "rsa-sha256":
            results[index] = _verify_one(raw, index, sig, saved)
            matched = True
    if not matched:
        raise TargetParseError("no RSA-SHA256 signature matches the supplied DKIM key")
    return tuple(results)
