# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Verify the first two IKEv1 Main Mode messages from one local exchange."""

from __future__ import annotations

import struct

from qureddy.scanners.ike.selection import matches_main_reply

# ISAKMP header, SA and proposal for the IPsec DOI, identity-only situation.
# RFC 2408 sections 3.1 to 3.6 and RFC 2409 Appendix A.
_HEADER = struct.Struct("!8s8s8sI")
_SA = struct.Struct("!BBHII")
_PROPOSAL = struct.Struct("!BBHBBBB")
_TRANSFORM = struct.Struct("!BBHBBH")
_VENDOR = struct.Struct("!BBH")
_ATTRIBUTE = struct.Struct("!HH")
_INITIAL_MAIN = bytes.fromhex("01100200 00000000")
_VENDOR_ID = 13
_BASIC = 0x8000
_DURATION = 12
_NAMES = {
    1: "Enc",
    2: "Hash",
    3: "Auth",
    4: "Group",
    14: "KeyLength",
    11: "LifeType",
    12: "LifeDuration",
}
_LABELS = {
    1: {1: "DES", 5: "3DES", 7: "AES"},
    2: {1: "MD5", 2: "SHA1", 4: "SHA2-256", 5: "SHA2-384", 6: "SHA2-512"},
    3: {1: "PSK", 3: "RSA_Sig"},
    11: {1: "Seconds", 2: "Kilobytes"},
}


def _attribute(data: bytes, offset: int) -> tuple[int, int, int]:
    """RFC 2409 permits the lifetime duration in either integer encoding."""
    kind, value = _ATTRIBUTE.unpack_from(data, offset)
    offset += _ATTRIBUTE.size
    if kind & _BASIC:
        return kind ^ _BASIC, value, offset
    end = offset + value
    if kind != _DURATION or not 0 < value <= _ATTRIBUTE.size or end > len(data):
        raise ValueError("Unsupported attribute encoding")
    return kind, int.from_bytes(data[offset:end]), end


def _label(kind: int, value: int) -> str:
    """An unrecognized numeric identifier cannot substantiate a named algorithm."""
    if kind not in _NAMES or not value:
        raise ValueError("Unsupported attribute")
    return _LABELS[kind][value] if kind in _LABELS else str(value)


def _policy(data: bytes) -> str:
    """Use the sender's field names in a stable order, independent of wire order."""
    values: dict[int, str] = {}
    offset = 0
    while offset < len(data):
        kind, value, offset = _attribute(data, offset)
        if kind in values:
            raise ValueError("Duplicate attribute")
        values[kind] = _label(kind, value)
    if not {1, 2, 3, 4} <= values.keys():
        raise ValueError("Incomplete policy")
    return " ".join(f"{name}={values[key]}" for key, name in _NAMES.items() if key in values)


def _transform_count(proposal: bytes) -> int:
    link, reserved, size, number, protocol, spi, count = _PROPOSAL.unpack_from(proposal)
    if (link, reserved, size, number, protocol, spi) != (0, 0, len(proposal), 1, 1, 0) or not count:
        raise ValueError("Expected one ISAKMP proposal")
    return int(count)


def _transforms(proposal: bytes) -> dict[int, str]:
    """Keep each alternative intact and preserve its transform number."""
    count = _transform_count(proposal)
    offset = _PROPOSAL.size
    policies: dict[int, str] = {}
    for remaining in reversed(range(count)):
        link, reserved, size, index, algorithm, padding = _TRANSFORM.unpack_from(proposal, offset)
        if (link, reserved, algorithm, padding) != (3 if remaining else 0, 0, 1, 0):
            raise ValueError("Invalid transform chain")
        if size < _TRANSFORM.size or index in policies or not index:
            raise ValueError("Invalid transform")
        policies[index] = _policy(proposal[offset + _TRANSFORM.size : offset + size])
        offset += size
    if offset != len(proposal):
        raise ValueError("Invalid proposal length")
    return policies


def _check_trailer(packet: bytes, offset: int, link: int) -> None:
    """Allow only vendor IDs after the initial SA."""
    while link == _VENDOR_ID:
        link, reserved, size = _VENDOR.unpack_from(packet, offset)
        if reserved or size <= _VENDOR.size:
            raise ValueError("Invalid vendor ID")
        offset += size
    if link or offset != len(packet):
        raise ValueError("Unexpected payload")


def _envelope(packet: bytes) -> tuple[bytes, bytes]:
    initiator, responder, exchange, length = _HEADER.unpack_from(packet)
    if (exchange, length) != (_INITIAL_MAIN, len(packet)):
        raise ValueError("Expected initial Main Mode")
    return initiator, responder


def _policies(packet: bytes) -> dict[int, str]:
    link, reserved, size, doi, situation = _SA.unpack_from(packet, _HEADER.size)
    end = _HEADER.size + size
    if (reserved, doi, situation) != (0, 1, 1) or end > len(packet):
        raise ValueError("Invalid SA")
    _check_trailer(packet, end, link)
    return _transforms(packet[_HEADER.size + _SA.size : end])


def verified_offers(request: bytes, response: bytes, text: str) -> tuple[str, ...]:
    """Return only sender alternatives from the exchange reported by ike-scan."""
    try:
        initiator, responder = _envelope(request)
        echoed, cookie = _envelope(response)
        if not any(initiator) or any(responder) or echoed != initiator:
            return ()
        offers = _policies(request)
        choices = _policies(response)
        if len(choices) != 1:
            return ()
        number, selected = choices.popitem()
        if offers.get(number) != selected or not matches_main_reply(text, cookie, selected):
            return ()
    except KeyError, ValueError, struct.error:
        return ()
    return tuple(offers.values())
