# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Bounded ike-scan output -> per-mode response -> typed transform evidence."""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass

from qureddy.core.ike import REJECTION, notification_rule
from qureddy.core.ike_vendor_id import (
    MAX_IKE_VENDOR_ID_OCTETS,
    MAX_IKE_VENDOR_IDS,
    redact_vendor_ids,
)
from qureddy.scanners.ike.selection import main_reply
from qureddy.scanners.ike.types import IKEMode, IKEParseStatus


@dataclass(frozen=True, slots=True)
class ParsedIKEResponse:
    """Responder facts from one exchange. Native selections retain their verified group."""

    mode: IKEMode
    status: IKEParseStatus
    dh_groups: tuple[tuple[int, str], ...] = ()
    encryption: tuple[str, ...] = ()
    prf: tuple[str, ...] = ()
    integrity: tuple[str, ...] = ()
    transforms_offered: int | None = None
    identity_exposed: bool = False
    responder_notify: str | None = None
    notify_code: int | None = None
    main_sa: str | None = None
    selected_ikev2_group: int | None = None
    vendor_id_lengths: tuple[int, ...] = ()

    @property
    def protocol_version(self) -> str:
        """Return the protocol version represented by this exchange mode."""
        return "IKEv2" if self.mode is IKEMode.IKEV2 else "IKEv1"


_HANDSHAKE_BANNERS = {
    "Main Mode": IKEMode.IKEV1_MAIN,
    "Aggressive Mode": IKEMode.IKEV1_AGGRESSIVE,
    "IKEv2 SA_INIT": IKEMode.IKEV2,
}
_DH_GROUP = re.compile(r"(?:DH_)?Group=(\d+):([A-Za-z0-9_.+\-]+)")
_ENCRYPTION = re.compile(r"Encr?=([A-Za-z0-9_.+\-]+)")
_KEY_LENGTH = re.compile(r"(?:^|[,\s]+)KeyLength=(\d+)")
_PRF = re.compile(r"(?:Prf|Hash)=([A-Za-z0-9_.+\-]+)")
_INTEGRITY = re.compile(r"Integ=([A-Za-z0-9_.+\-]+)")
_TRANSFORM_COUNT = re.compile(r"\((\d+) transforms?\)", re.IGNORECASE)
_MAX_NOTIFY_CODE = 65535
# Only a top-level VID starts a field. Scan delimiters once, including
# line ends so a truncated annotation cannot hide the next line.
_VENDOR_MARK = re.compile(r"(?<!\S)VID=|[()\r\n]|\Z")
_VENDOR_ID = re.compile(
    rf"VID=((?:[0-9a-fA-F]{{2}}){{1,{MAX_IKE_VENDOR_ID_OCTETS}}})"
    r"(?:[ \t]+\([^\r\n]*\))?[ \t]*"
)
_ZERO_RESPONDER_COOKIE = re.compile(r"\bCKY-R\s*=\s*0{16}\b", re.IGNORECASE)
_ZERO_RESPONDER_SPI = re.compile(r"\bSPIr\s*=\s*0{16}\b", re.IGNORECASE)
_IKEV2_FLAGS = re.compile(r"\bflags\s*=\s*0x([0-9a-f]{2})\b", re.IGNORECASE)
_IKEV2_RESPONSE_FLAG = 0x20
_NOTIFICATION = re.compile(
    r"\bNotify(?:\s+message)?(?:[ \t]+(\d+))?[ \t]*(?:\(|=)([A-Z][A-Z0-9_-]{2,})(?=\)|\s|$)",
    re.IGNORECASE,
)


def _parse_transform(
    text: str,
) -> tuple[tuple[tuple[int, str], ...], tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    """Read transform identifiers exactly as ``ike-scan`` printed them."""
    groups = tuple((int(number), name) for number, name in _DH_GROUP.findall(text))
    encryption = _parse_encryption(text)
    return groups, encryption, tuple(_PRF.findall(text)), tuple(_INTEGRITY.findall(text))


def _parse_encryption(text: str) -> tuple[str, ...]:
    """Associate each key length with its encryption token on the same output line."""
    algorithms: list[str] = []
    for line in text.splitlines():
        matches = list(_ENCRYPTION.finditer(line))
        for index, match in enumerate(matches):
            window_end = matches[index + 1].start() if index + 1 < len(matches) else len(line)
            key_length = _KEY_LENGTH.search(line, match.end(), window_end)
            name = match.group(1)
            algorithms.append(f"{name}_{key_length.group(1)}" if key_length else name)
    return tuple(algorithms)


def _notification(text: str) -> tuple[str | None, int | None]:
    """Preserve the reported name and code. Ambiguous replies cannot prove a rejection."""
    matches = list(_NOTIFICATION.finditer(text))
    if len(matches) > 1:
        return "MULTIPLE", None
    if not matches:
        return None, None
    digits, name = matches[0].groups()
    if digits and (len(digits) > len(str(_MAX_NOTIFY_CODE)) or int(digits) > _MAX_NOTIFY_CODE):
        return "MALFORMED", None
    return name.upper(), int(digits) if digits else None


def _is_request(mode: IKEMode, text: str) -> bool:
    """An explicit request flag rules out a peer reply, including a notification."""
    flags = _IKEV2_FLAGS.search(text)
    return (
        mode is IKEMode.IKEV2
        and flags is not None
        and int(flags.group(1), 16) & _IKEV2_RESPONSE_FLAG == 0
    )


def _notification_response(mode: IKEMode, text: str) -> ParsedIKEResponse | None:
    notify, code = _notification(text)
    if notify is None:
        return None
    status = (
        IKEParseStatus.REJECTED
        if notification_rule(mode.value, notify, code) == REJECTION
        else IKEParseStatus.NOTIFIED
    )
    return ParsedIKEResponse(mode=mode, status=status, responder_notify=notify, notify_code=code)


def _identity_exposed(mode: IKEMode, text: str) -> bool:
    return mode is IKEMode.IKEV1_AGGRESSIVE and all(
        marker in text for marker in ("KeyExchange(", "Nonce(", "ID(Type=")
    )


def _unbound_reply(mode: IKEMode, text: str) -> bool:
    """Exclude requests, duplicate replies and handshakes labelled for another mode."""
    if _is_request(mode, text) or text.count("Handshake returned") > 1:
        return True
    if "Handshake returned" in text and _NOTIFICATION.search(text):
        return True
    return any(
        expected is not mode and f"{label} Handshake returned" in text
        for label, expected in _HANDSHAKE_BANNERS.items()
    )


def record_vendor_id_length(lengths: list[int], octets: int) -> None:
    """Count repeated payloads individually and bound storage during both parser walks."""
    if len(lengths) < MAX_IKE_VENDOR_IDS and 0 < octets <= MAX_IKE_VENDOR_ID_OCTETS:
        lengths.append(octets)


def _vendor_fields(text: str) -> Iterator[tuple[int, int]]:
    """Yield disjoint field offsets. Track label depth without copying peer data."""
    start = None
    depth = 0
    for mark in _VENDOR_MARK.finditer(text):
        match mark[0]:
            case "(":
                depth += 1
            case ")" if depth:
                depth -= 1
            case ")":
                start = None
            case "VID=" if depth:
                continue
            case _:
                if start is not None and depth == 0:
                    yield start, mark.start()
                start = mark.start() if mark[0] == "VID=" else None
                depth = 0


def _vendor_id_lengths(text: str) -> tuple[int, ...]:
    """Validate one whole field at a time so a bad body cannot suppress a later ID."""
    lengths: list[int] = []
    for start, end in _vendor_fields(text):
        if match := _VENDOR_ID.fullmatch(text, start, end):
            record_vendor_id_length(lengths, (match.end(1) - match.start(1)) // 2)
            if len(lengths) == MAX_IKE_VENDOR_IDS:
                break
    return tuple(lengths)


def parse_ike_scan_output(
    mode: IKEMode,
    *,
    text: str,
) -> ParsedIKEResponse:
    """Classify one completed process result without size-based crypto inference."""
    # Check conflicts on the original stream. Redacting the end of a malformed
    # line must never hide a request flag, second reply or zero responder SPI.
    if _unbound_reply(mode, text):
        return ParsedIKEResponse(mode=mode, status=IKEParseStatus.UNBOUND)
    reply = redact_vendor_ids(text)
    notification = _notification_response(mode, reply)
    if notification is not None:
        return notification
    if "Handshake returned" not in reply:
        return ParsedIKEResponse(
            mode=mode,
            status=IKEParseStatus.NO_RESPONSE,
        )
    if _ZERO_RESPONDER_COOKIE.search(text) or _ZERO_RESPONDER_SPI.search(text):
        return ParsedIKEResponse(
            mode=mode,
            status=IKEParseStatus.UNBOUND,
        )
    count = _TRANSFORM_COUNT.search(reply)
    selection = main_reply(reply) if mode is IKEMode.IKEV1_MAIN and count is None else None
    groups, encryption, prf, integrity = _parse_transform(selection or reply)
    return ParsedIKEResponse(
        mode=mode,
        status=IKEParseStatus.RESPONDED,
        dh_groups=groups,
        encryption=encryption,
        prf=prf,
        integrity=integrity,
        transforms_offered=int(count.group(1)) if count is not None else None,
        identity_exposed=_identity_exposed(mode, reply),
        main_sa=selection,
        vendor_id_lengths=_vendor_id_lengths(text),
    )
