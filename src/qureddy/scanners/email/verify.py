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


def _verify_one(raw: bytes, index: int, sig: DKIMSignature, saved: SavedKey) -> DKIMSignature:
    """Keep library logging private. A saved key does not authenticate its publisher."""
    logger = logging.Logger("email.saved_key")
    logger.disabled = True
    now = datetime.now(UTC)
    try:
        passed = dkim.DKIM(raw, logger=logger).verify(idx=index, dnsfunc=saved.lookup)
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
    """Use message order for dkimpy indices, before the inventory sorts by digest.

    Supports verification of:
    - RSA-SHA256 signatures (RFC 6376)
    - RSA-SHA1 signatures (RFC 6376, deprecated per RFC 8301)
    - Ed25519-SHA256 signatures (RFC 8463)
    """
    saved = read_key(key_file)
    results = list(signatures)
    matched = False

    # Map key algorithm to compatible signature algorithms
    compatible_algos = {
        "RSA": ("rsa-sha256", "rsa-sha1"),
        "Ed25519": ("ed25519-sha256",),
    }
    allowed_algos = compatible_algos.get(saved.key.algorithm, ())

    for index, sig in enumerate(signatures):
        owner = f"{sig.selector}._domainkey.{sig.domain}".lower()
        if owner == saved.key.owner and sig.signature_algorithm in allowed_algos:
            results[index] = _verify_one(raw, index, sig, saved)
            matched = True
    if not matched:
        algo_desc = " or ".join(allowed_algos) if allowed_algos else saved.key.algorithm
        raise TargetParseError(f"no {algo_desc} signature matches the supplied DKIM key")
    return tuple(results)
