# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""TLS 1.3 key schedule for TLS_AES_256_GCM_SHA384 (RFC 8446 section 7).

Shared by the lab client and the offline recovery script, so the adversary
side demonstrably runs the same public arithmetic as an endpoint.
"""

from __future__ import annotations

import hashlib
import hmac
import struct

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

HASH = hashlib.sha384
HLEN = 48
ZERO = bytes(HLEN)
GROUP_X25519 = 0x001D
GROUP_X25519MLKEM768 = 0x11EC
GROUP_NAMES = {GROUP_X25519: "X25519", GROUP_X25519MLKEM768: "X25519MLKEM768"}
HRR_RANDOM = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")


def extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt, ikm, HASH).digest()


def expand_label(secret: bytes, label: str, context: bytes, length: int) -> bytes:
    full = b"tls13 " + label.encode()
    info = struct.pack("!HB", length, len(full)) + full + bytes([len(context)]) + context
    out, block, counter = b"", b"", 1
    while len(out) < length:
        block = hmac.new(secret, block + info + bytes([counter]), HASH).digest()
        out += block
        counter += 1
    return out[:length]


def derive(secret: bytes, label: str, transcript: bytes) -> bytes:
    return expand_label(secret, label, HASH(transcript).digest(), HLEN)


def handshake_secret(shared: bytes) -> bytes:
    early = extract(ZERO, ZERO)
    return extract(derive(early, "derived", b""), shared)


def master_secret(hs_secret: bytes) -> bytes:
    return extract(derive(hs_secret, "derived", b""), ZERO)


def finished_mac(traffic_secret: bytes, transcript: bytes) -> bytes:
    key = expand_label(traffic_secret, "finished", b"", HLEN)
    return hmac.new(key, HASH(transcript).digest(), HASH).digest()


class RecordKeys:
    """AES-256-GCM write key and IV for one direction, with its sequence."""

    def __init__(self, traffic_secret: bytes) -> None:
        self.secret = traffic_secret
        self.key = expand_label(traffic_secret, "key", b"", 32)
        self.iv = expand_label(traffic_secret, "iv", b"", 12)
        self.seq = 0

    def _nonce(self) -> bytes:
        seq = self.seq.to_bytes(12, "big")
        self.seq += 1
        return bytes(a ^ b for a, b in zip(self.iv, seq, strict=True))

    def open(self, header: bytes, body: bytes) -> tuple[int, bytes]:
        """Return (inner content type, plaintext). Raises InvalidTag on a wrong key."""
        inner = AESGCM(self.key).decrypt(self._nonce(), body, header).rstrip(b"\x00")
        return inner[-1], inner[:-1]

    def seal(self, content_type: int, plaintext: bytes) -> bytes:
        inner = plaintext + bytes([content_type])
        header = b"\x17\x03\x03" + struct.pack("!H", len(inner) + 16)
        return header + AESGCM(self.key).encrypt(self._nonce(), inner, header)


def split_records(stream: bytes) -> list[tuple[bytes, bytes]]:
    """Split a TCP byte stream into (5-byte header, body) TLS records."""
    records, offset = [], 0
    while offset + 5 <= len(stream):
        length = struct.unpack("!H", stream[offset + 3 : offset + 5])[0]
        records.append((stream[offset : offset + 5], stream[offset + 5 : offset + 5 + length]))
        offset += 5 + length
    return records


def split_handshake(buffer: bytes) -> tuple[list[bytes], bytes]:
    """Split complete handshake messages off a buffer. Returns (messages, rest)."""
    messages = []
    while len(buffer) >= 4:
        length = int.from_bytes(buffer[1:4], "big")
        if len(buffer) < 4 + length:
            break
        messages.append(buffer[: 4 + length])
        buffer = buffer[4 + length :]
    return messages, buffer


def hello_key_share(hello: bytes, *, server: bool) -> tuple[int, bytes]:
    """Return (group, key_exchange) from a ClientHello or ServerHello message."""
    offset = 4 + 2 + 32
    offset += 1 + hello[offset]  # session id
    if server:
        offset += 2 + 1  # cipher suite, compression
    else:
        offset += 2 + struct.unpack("!H", hello[offset : offset + 2])[0]
        offset += 1 + hello[offset]
    end = offset + 2 + struct.unpack("!H", hello[offset : offset + 2])[0]
    offset += 2
    while offset < end:
        ext_type, ext_len = struct.unpack("!HH", hello[offset : offset + 4])
        body = hello[offset + 4 : offset + 4 + ext_len]
        if ext_type == 51:
            if not server:
                body = body[2:]  # client sends a list; the lab client sends one entry
            group, length = struct.unpack("!HH", body[:4])
            return group, body[4 : 4 + length]
        offset += 4 + ext_len
    raise ValueError("key_share extension missing")
