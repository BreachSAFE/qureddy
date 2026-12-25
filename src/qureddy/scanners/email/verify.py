# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Verify original message bytes using one selected key provider per invocation."""

from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import re
from datetime import UTC, datetime
from typing import TYPE_CHECKING

import dkim  # type: ignore[import-untyped]
from dkim.canonicalization import CanonicalizationPolicy  # type: ignore[import-untyped]

from qureddy.core.email import DKIMSignature
from qureddy.core.errors import TargetParseError
from qureddy.scanners.email.ed25519 import verify_ed25519
from qureddy.scanners.email.eml import dns_name
from qureddy.scanners.email.saved_key import read_key
from qureddy.scanners.email.signing_dns import SigningDNS

if TYPE_CHECKING:
    from pathlib import Path

    from qureddy.scanners.email.profile import EmailProfile
    from qureddy.scanners.email.saved_key import SavedKey


_QUERY_METHOD = re.compile(rb"[A-Za-z](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:/[^:;]+)?")


def _select_query(value: bytes) -> bytes:
    """RFC 6376 §3.5. Ignore unknown methods, keeping the sole supported TXT method."""
    methods = [part.strip() for part in value.split(b":")]
    if b"dns/txt" not in methods or not all(_QUERY_METHOD.fullmatch(m) for m in methods):
        raise dkim.ValidationError("no usable DKIM query method")
    return b"dns/txt"


def _verification_fields(header: bytes) -> dict[bytes, bytes]:
    """Normalize lookup fields only. The original header is still passed to hash_headers."""
    fields: dict[bytes, bytes] = dkim.parse_tag_value(header)
    fields[b"q"] = _select_query(fields.get(b"q", b"dns/txt"))
    for field in (b"d", b"s"):
        fields[field] = dns_name(fields[field]).encode("ascii")
    if b"i" in fields:
        local, sep, domain = fields[b"i"].rpartition(b"@")
        if not sep:
            raise dkim.ValidationError("missing AUID domain")
        fields[b"i"] = local + sep + dns_name(domain).encode("ascii")
    dkim.validate_signature_fields(fields)
    return fields


def _decode(value: bytes) -> bytes:
    return base64.b64decode(b"".join(value.split()), validate=True)


def _signed_body(policy: CanonicalizationPolicy, raw: bytes, fields: dict[bytes, bytes]) -> bytes:
    """RFC 6376 §3.5. Reject a length beyond the canonical body before slicing."""
    body: bytes = policy.canonicalize_body(raw)
    length = int(fields.get(b"l", len(body)))
    if length > len(body):
        raise dkim.ValidationError("body length exceeds canonical body")
    return body[:length]


def _check_signature(verifier: dkim.DKIM, index: int, saved: SavedKey) -> bool:
    """Use dkimpy's canonicalization and original wire index for either signing method."""
    headers = [h for h in verifier.headers if h[0].lower() == b"dkim-signature"]
    header = headers[index]
    fields = _verification_fields(header[1])
    if saved.strict_identity and not _exact_identity(fields):
        return False
    included = [name.strip().lower() for name in fields[b"h"].split(b":")]
    policy = CanonicalizationPolicy.from_c_value(fields.get(b"c", b"simple/simple"))
    if saved.key.algorithm == "RSA":
        if b"l" in fields:
            _signed_body(policy, verifier.body, fields)
        return bool(verifier.verify_sig(fields, included, header, saved.lookup))
    body = _signed_body(policy, verifier.body, fields)
    if not hmac.compare_digest(hashlib.sha256(body).digest(), _decode(fields[b"bh"])):
        return False
    digest = hashlib.sha256()
    canonical = policy.canonicalize_headers(verifier.headers)
    dkim.hash_headers(digest, policy, canonical, included, header, fields)
    return verify_ed25519(saved.spki, _decode(fields[b"b"]), digest.digest())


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
        passed = _check_signature(verifier, index, saved)
    except dkim.ValidationError:
        # Includes body mismatch and signature validity checks. Never guess which failed.
        passed = False
    except (
        dkim.DKIMException,
        dkim.InvalidTagValueList,
        LookupError,
        TypeError,
        ValueError,
        OverflowError,
    ) as exc:
        raise TargetParseError("cannot check the supplied DKIM signature") from exc
    return DKIMSignature.model_validate(
        {
            **sig.model_dump(),
            "public_key": saved.key,
            "verifier": "dkimpy-openssl-offline"
            if saved.key.algorithm == "Ed25519"
            else "dkimpy-offline",
            "verified_at": now,
            "verified": passed,
            "reason": None,
        }
    )


def _dns_verdict(sig: DKIMSignature, failure: str | None) -> DKIMSignature:
    """RFC 6376 §6.1.2 distinguishes unavailable DNS from a permanent key failure."""
    if failure == "unchecked":
        return sig
    verifier = "dkimpy-openssl-dns" if sig.signature_algorithm == "ed25519-sha256" else "dkimpy-dns"
    fields = sig.model_dump()
    fields["verifier"] = verifier
    if failure:
        fields.update(
            verified=False if failure != "temporary_error" else None,
            verified_at=datetime.now(UTC),
            reason=failure,
        )
    return DKIMSignature.model_validate(fields)


def _keys(
    key_file: Path | None, profile: EmailProfile | SigningDNS | None, owners: tuple[str, ...]
) -> dict[str, SavedKey]:
    """Resolve only one source for all signatures and keep repeated owners cached."""
    if key_file is not None:
        explicit = read_key(key_file)
        return {explicit.key.owner: explicit}
    return profile.keys(owners) if profile else {}


def verify_message(
    raw: bytes,
    signatures: dict[int, DKIMSignature],
    key_file: Path | None,
    profile: EmailProfile | SigningDNS | None = None,
) -> tuple[DKIMSignature, ...]:
    """Use message order for dkimpy indices, before the inventory sorts by digest."""
    owners = tuple(f"{sig.selector}._domainkey.{sig.domain}".lower() for sig in signatures.values())
    keys = _keys(key_file, profile, owners)
    results = dict(signatures)
    failures = profile.failures if isinstance(profile, SigningDNS) else {}
    matched = False
    for (index, sig), owner in zip(signatures.items(), owners, strict=True):
        saved = keys.get(owner)
        if saved and sig.signature_algorithm == f"{saved.key.algorithm.lower()}-sha256":
            results[index] = _verify_one(raw, index, sig, saved)
            matched = True
            if isinstance(profile, SigningDNS):
                results[index] = _dns_verdict(results[index], None)
        elif owner in failures:
            results[index] = _dns_verdict(sig, failures[owner])
    if key_file is not None and not matched:
        raise TargetParseError("no SHA256 signature matches the supplied DKIM key")
    return tuple(results.values())
