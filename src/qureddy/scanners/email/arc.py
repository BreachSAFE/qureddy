# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Bounded outer headers → ARC set structure → optional saved-key verification.

RFC 8617 §5.2 requires checking the latest message signature and every seal.
The authentication-results payload stays opaque and cannot earn DKIM points.
No lookup may leave the supplied key map, including on partial key coverage.
"""

from __future__ import annotations

import base64
import logging
import re
from typing import TYPE_CHECKING

import dkim  # type: ignore[import-untyped]

from qureddy.core.email_arc import MAX_ARC_SETS, ARCObservation, ARCSignature, verification_owners
from qureddy.core.errors import TargetParseError
from qureddy.scanners.email.eml import dns_name

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping

    from qureddy.core.email_arc import ARCAlgorithm
    from qureddy.scanners.email.saved_key import SavedKey

_AAR = b"arc-authentication-results"
_AMS = b"arc-message-signature"
_SEAL = b"arc-seal"
_ORDER = (_AAR, _AMS, _SEAL)
_FORBIDDEN = {*_ORDER, b"authentication-results"}
_ALLOWED_SEAL = {b"a", b"b", b"cv", b"d", b"s", b"t"}
_METHODS: dict[bytes, ARCAlgorithm] = {
    b"rsa-sha256": "rsa-sha256",
    b"ed25519-sha256": "ed25519-sha256",
    b"rsa-sha1": "rsa-sha1",
}
_MAX_HEADERS = 256 * 1024
_FOLD = re.compile(rb"\r?\n(?=[ \t])")
type _Header = tuple[bytes, bytes]
type _Tags = dict[bytes, bytes]
type _Sets = dict[int, dict[bytes, tuple[_Header, _Tags]]]


def _after_comment(value: bytes, start: int) -> int:
    """Skip escaped parentheses and nested comments in one pass, without recursion."""
    depth = 1
    index = start + 1
    while index < len(value):
        byte = value[index]
        index += 1
        if byte == ord("\\"):
            index += 1
        elif byte == ord("("):
            depth += 1
        elif byte == ord(")"):
            depth -= 1
            if not depth:
                return index
    raise ValueError("unfinished ARC comment")


def _cfws(value: bytes) -> bytes:
    """RFC 5322 §3.2.2. Consume only leading comments and folding whitespace."""
    index = 0
    while index < len(value):
        if value[index] in b" \t":
            index += 1
        elif value[index] == ord("("):
            index = _after_comment(value, index)
        else:
            break
    return value[index:]


def _instance(value: bytes) -> tuple[int, bytes]:
    """RFC 8617 §3.9 requires a leading instance. An AAR payload can contain other i tags."""
    tail = _cfws(_FOLD.sub(b"", value))
    for token in (b"i", b"="):
        if not tail.startswith(token):
            raise ValueError("missing ARC instance")
        tail = _cfws(tail[1:])
    match = re.match(rb"[0-9]{1,2}", tail)
    if not match or not 1 <= (position := int(match[0])) <= MAX_ARC_SETS:
        raise ValueError("invalid ARC position")
    rest = _cfws(tail[match.end() :])
    if not rest.startswith(b";"):
        raise ValueError("missing ARC delimiter")
    return position, rest[1:]


def _owner(tags: _Tags) -> str:
    """Normalize only the saved-key index, preserving signed bytes for verification."""
    return (tags[b"s"] + b"._domainkey." + tags[b"d"]).decode("ascii")


def _signed_headers(tags: _Tags) -> list[bytes]:
    return [name.strip().lower() for name in tags[b"h"].split(b":")]


def _check_ams(tags: _Tags) -> None:
    """RFC 8617 §4.1.2. Ignore AMS version tags and reject prohibited header coverage."""
    tags.pop(b"v", None)
    signed = _signed_headers(tags)
    if b"from" not in signed or b"" in signed or _FORBIDDEN.intersection(signed):
        raise ValueError("invalid AMS signed header list")
    if not base64.b64decode(b"".join(tags[b"bh"].split()), validate=True):
        raise ValueError("empty AMS body hash")


def _check_seal(tags: _Tags) -> None:
    """Normalize cv for comparison only. RFC 8617 §3.9 permits CFWS around '='."""
    (key,) = [name for name in tags if name.startswith(b"cv") and not _cfws(name[2:])]
    tags[b"cv"] = _cfws(tags.pop(key)).lower()
    if tags.keys() - _ALLOWED_SEAL:
        raise ValueError("unsupported seal tag")


def _tags(name: bytes, value: bytes) -> _Tags:
    """Check the structural obligations in RFC 8617 §§4.1.1 to 4.1.3."""
    if name == _AAR:
        server, delimiter, result = value.partition(b";")
        if not all((server.strip(), delimiter, result.strip())):
            raise ValueError("incomplete ARC authentication results")
        return {}
    tags: _Tags = dkim.parse_tag_value(value)
    if name == _SEAL:
        _check_seal(tags)
    else:
        _check_ams(tags)
    if b"i" in tags or any(not re.fullmatch(rb"[A-Za-z][A-Za-z0-9_]*", key) for key in tags):
        raise ValueError("invalid ARC tag")
    signature = base64.b64decode(b"".join(tags[b"b"].split()), validate=True)
    if not all((tags[b"a"], signature)):
        raise ValueError("empty ARC method or signature")
    return _signature_fields(tags)


def _collect(headers: Iterable[_Header]) -> _Sets:
    sets: _Sets = {}
    size = 0
    for name, value in headers:
        kind = name.lower()
        if kind not in _ORDER:
            continue
        size += len(name) + len(value)
        if size > _MAX_HEADERS:
            raise ValueError("oversize ARC chain")
        position, content = _instance(value)
        fields = sets.setdefault(position, {})
        if kind in fields:
            raise ValueError("duplicate ARC field")
        fields[kind] = (name, value), _tags(kind, content)
    return sets


def _declaration(position: int, name: bytes, tags: _Tags) -> ARCSignature:
    """Keep only normalized signer facts. Unknown tag values stay outside the report."""
    return ARCSignature(
        instance=position,
        role="ams" if name == _AMS else "seal",
        owner=_owner(tags),
        algorithm=_METHODS.get(tags[b"a"].lower()),
    )


def _structure(sets: _Sets) -> ARCObservation:
    """An unbroken sequence with valid cv claims still has unchecked signatures."""
    count = len(sets)
    declarations = []
    for position in range(1, count + 1):
        group = sets.get(position)
        if not group or group.keys() != set(_ORDER):
            return ARCObservation(sets=count, structure="invalid", reason="invalid_set")
        seal = group[_SEAL][1]
        expected = b"none" if position == 1 else b"pass"
        if seal[b"cv"] != expected:
            return ARCObservation(sets=count, structure="invalid", reason="invalid_cv")
        for name in (_AMS, _SEAL):
            declarations.append(_declaration(position, name, group[name][1]))
    signatures = tuple(declarations)
    return ARCObservation(
        sets=count,
        structure="complete",
        signatures=signatures,
        owners=verification_owners(signatures, count),
    )


def assess_arc(headers: Iterable[tuple[str, str]]) -> ARCObservation | None:
    """Summarize the outer message's ARC fields without retaining authentication claims."""
    try:
        sets = _collect(
            (name.encode("ascii"), value.encode("utf-8", errors="surrogateescape"))
            for name, value in headers
            if name.lower().startswith("arc-")
        )
        return _structure(sets) if sets else None
    except ValueError, KeyError, dkim.InvalidTagValueList:
        return ARCObservation(sets=0, structure="invalid", reason="invalid_header")


def _verify_ams(verifier: dkim.DKIM, sets: _Sets, keys: Mapping[str, SavedKey]) -> bool:
    """Check only the latest AMS. Earlier message bodies can legitimately differ."""
    header, fields = sets[len(sets)][_AMS]
    key = keys[_owner(fields)]
    dkim.validate_signature_fields(fields, [b"a", b"b", b"bh", b"d", b"h", b"s"], arc=True)
    if b"l" in fields:
        policy = dkim.CanonicalizationPolicy.from_c_value(fields.get(b"c"))
        if int(fields[b"l"]) > len(policy.canonicalize_body(verifier.body)):
            return False
    return bool(verifier.verify_sig(fields, _signed_headers(fields), header, key.lookup))


def _signature_fields(tags: _Tags) -> _Tags:
    """Use A-labels for saved-key selection only. Signed bytes stay untouched."""
    fields = tags.copy()
    for name in (b"d", b"s"):
        fields[name] = dns_name(fields[name]).encode("ascii")
    return fields


def _verify_seals(verifier: dkim.DKIM, sets: _Sets, keys: Mapping[str, SavedKey]) -> bool:
    """RFC 8617 §§5.1.1 and 5.2. Verify newest first, hashing sets in increasing order."""
    ordered = [sets[i][name][0] for i in range(1, len(sets) + 1) for name in _ORDER]
    for position in range(len(sets), 0, -1):
        header, tags = sets[position][_SEAL]
        key = keys[_owner(tags)]
        fields = tags | {b"c": b"relaxed/relaxed"}
        dkim.validate_signature_fields(fields, [b"a", b"b", b"d", b"s", b"cv"], arc=True)
        # dkimpy selects repeated header names from the bottom up. Only ARC
        # fields preceding this seal in signing order belong in its hash.
        preceding = ordered[: position * len(_ORDER) - 1]
        verifier.headers = preceding[::-1]
        names = [name.lower() for name, _ in preceding]
        if not verifier.verify_sig(fields, names, header, key.lookup):
            return False
    return True


def _supported(sets: _Sets, keys: Mapping[str, SavedKey]) -> bool:
    """Pinned dkimpy 1.1.8 exposes only RSA-SHA256 for ARC signatures."""
    fields = [group[_SEAL][1] for group in sets.values()]
    fields.append(sets[len(sets)][_AMS][1])
    return all(
        tags[b"a"] == b"rsa-sha256" and keys[_owner(tags)].key.algorithm == "RSA" for tags in fields
    )


def _bound_keys(arc: ARCObservation, keys: Mapping[str, SavedKey]) -> dict[str, SavedKey]:
    """A matching filename cannot substitute for the owner from the saved DNS answer."""
    return {
        name: saved
        for name in arc.owners
        if (saved := keys.get(name)) is not None and saved.key.owner == name
    }


def _with_keys(arc: ARCObservation, keys: Mapping[str, SavedKey]) -> ARCObservation:
    """Rebuild key facts on every check. An earlier AMS stays a declaration only."""
    signatures = []
    for sig in arc.signatures:
        saved = keys.get(sig.owner) if sig.requires_key(arc.sets) else None
        bits = None
        if (
            saved
            and sig.algorithm
            and sig.algorithm.partition("-")[0] == saved.key.algorithm.lower()
        ):
            bits = saved.key.bits
        signatures.append(sig.model_copy(update={"key_bits": bits}))
    return arc.model_copy(
        update={"signatures": tuple(signatures), "verification": "unchecked", "reason": None}
    )


def _check_signatures(
    verifier: dkim.DKIM, sets: _Sets, arc: ARCObservation, matched: Mapping[str, SavedKey]
) -> ARCObservation:
    """Missing or unsupported keys leave the observed methods intact and unchecked."""
    if len(matched) != len(arc.owners):
        return arc.model_copy(update={"reason": "missing_keys"})
    if not _supported(sets, matched):
        return arc.model_copy(update={"reason": "unsupported_method"})
    if _verify_ams(verifier, sets, matched) and _verify_seals(verifier, sets, matched):
        return arc.model_copy(update={"verification": "pass"})
    return _failed(arc)


def _failed(arc: ARCObservation) -> ARCObservation:
    """Keep the same sanitized result for verifier exceptions and signature failures."""
    return arc.model_copy(update={"verification": "fail", "reason": "signature_failed"})


def verify_arc(raw: bytes, arc: ARCObservation, keys: Mapping[str, SavedKey]) -> ARCObservation:
    """Verify a saved chain with exact supplied owners. Missing keys remain unchecked."""
    if arc.structure != "complete":
        return arc
    updated = _with_keys(arc, {})
    matched = _bound_keys(arc, keys)
    if not matched:
        return updated.model_copy(update={"reason": "missing_keys"})
    logger = logging.Logger("email.saved_arc")
    logger.disabled = True
    try:
        verifier = dkim.DKIM(raw, logger=logger)
        sets = _collect(verifier.headers)
        if not sets or _structure(sets) != updated:
            return updated.model_copy(update={"reason": "source_mismatch"})
        updated = _with_keys(updated, matched)
        return _check_signatures(verifier, sets, updated, matched)
    except (
        dkim.DKIMException,
        dkim.InvalidTagValueList,
        dkim.InvalidCanonicalizationPolicyError,
        LookupError,
        ValueError,
        OverflowError,
        TargetParseError,
    ):
        # Parser diagnostics can include raw tags. Only a bounded classification leaves here.
        return _failed(updated)
