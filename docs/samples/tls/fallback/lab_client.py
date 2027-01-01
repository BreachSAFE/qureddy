# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Lab TLS 1.3 client that offers exactly one group and keeps its X25519 scalar.

A production client erases the ephemeral private key. This one writes it to a
JSON file. In the lab that file stands in for the output of Shor's algorithm
run against the 32-byte public share visible in the ClientHello.

The client skips certificate-chain validation: the lab listener is a local
OpenSSL process with a self-signed ML-DSA-87 certificate. It does verify the
server Finished MAC, so a wrong shared secret stops the handshake.
"""

from __future__ import annotations

import hmac
import json
import os
import socket
import struct
import sys

import tls13
from cryptography.hazmat.primitives.asymmetric import mlkem
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

SIGALGS = (0x0906, 0x0905, 0x0904, 0x0403, 0x0804)  # mldsa87 first


def ext(ext_type: int, body: bytes) -> bytes:
    return struct.pack("!HH", ext_type, len(body)) + body


def client_hello(group: int, share: bytes, host: str) -> bytes:
    name = host.encode()
    sni = struct.pack("!HBH", len(name) + 3, 0, len(name)) + name
    sigs = b"".join(struct.pack("!H", s) for s in SIGALGS)
    entry = struct.pack("!HH", group, len(share)) + share
    extensions = (
        ext(0, sni)
        + ext(10, struct.pack("!HH", 2, group))
        + ext(13, struct.pack("!H", len(sigs)) + sigs)
        + ext(43, b"\x02\x03\x04")
        + ext(51, struct.pack("!H", len(entry)) + entry)
    )
    body = (
        b"\x03\x03"
        + os.urandom(32)
        + b"\x00"  # legacy version, random, empty session id
        + b"\x00\x02\x13\x02"
        + b"\x01\x00"  # TLS_AES_256_GCM_SHA384, null compression
        + struct.pack("!H", len(extensions))
        + extensions
    )
    return b"\x01" + len(body).to_bytes(3, "big") + body


class Reader:
    def __init__(self, sock: socket.socket) -> None:
        self.sock, self.buf = sock, b""

    def record(self) -> tuple[bytes, bytes] | None:
        while True:
            if len(self.buf) >= 5:
                need = 5 + struct.unpack("!H", self.buf[3:5])[0]
                if len(self.buf) >= need:
                    rec, self.buf = self.buf[:need], self.buf[need:]
                    return rec[:5], rec[5:]
            chunk = self.sock.recv(65536)
            if not chunk:
                return None
            self.buf += chunk


def run(port: int, group: int, request: bytes) -> dict:
    x_priv = X25519PrivateKey.generate()
    x_pub = x_priv.public_key().public_bytes_raw()
    kem = mlkem.MLKEM768PrivateKey.generate() if group == tls13.GROUP_X25519MLKEM768 else None
    share = (kem.public_key().public_bytes_raw() + x_pub) if kem else x_pub
    result = {
        "port": port,
        "offered_group": tls13.GROUP_NAMES[group],
        "x25519_private": x_priv.private_bytes_raw().hex(),
        "x25519_public": x_pub.hex(),
    }
    sock = socket.create_connection(("127.0.0.1", port), timeout=5)
    result["client_port"] = sock.getsockname()[1]
    hello = client_hello(group, share, "localhost")
    sock.sendall(b"\x16\x03\x01" + struct.pack("!H", len(hello)) + hello)
    reader = Reader(sock)

    header, body = reader.record()
    if header[0] == 21:
        result["outcome"] = f"fatal alert {body[1]}"
        sock.close()
        return result
    server_hello = body
    transcript = hello + server_hello
    _, server_share = tls13.hello_key_share(server_hello, server=True)
    if kem:
        shared = kem.decapsulate(server_share[:1088]) + x_priv.exchange(
            X25519PublicKey.from_public_bytes(server_share[1088:])
        )
    else:
        shared = x_priv.exchange(X25519PublicKey.from_public_bytes(server_share))

    hs = tls13.handshake_secret(shared)
    c_hs = tls13.RecordKeys(tls13.derive(hs, "c hs traffic", transcript))
    s_hs = tls13.RecordKeys(tls13.derive(hs, "s hs traffic", transcript))

    pending, finished = b"", False
    while not finished:
        header, body = reader.record()
        if header[0] == 20:
            continue  # compatibility ChangeCipherSpec
        _, plain = s_hs.open(header, body)
        messages, pending = tls13.split_handshake(pending + plain)
        for message in messages:
            if message[0] == 20:
                expected = tls13.finished_mac(s_hs.secret, transcript)
                if not hmac.compare_digest(expected, message[4:]):
                    raise SystemExit("server Finished MAC mismatch")
                finished = True
            transcript += message

    master = tls13.master_secret(hs)
    c_ap = tls13.RecordKeys(tls13.derive(master, "c ap traffic", transcript))
    s_ap = tls13.RecordKeys(tls13.derive(master, "s ap traffic", transcript))
    verify = tls13.finished_mac(c_hs.secret, transcript)
    sock.sendall(c_hs.seal(22, b"\x14" + len(verify).to_bytes(3, "big") + verify))
    sock.sendall(c_ap.seal(23, request))

    response = b""
    sock.settimeout(2)
    try:
        while (rec := reader.record()) is not None:
            inner, plain = s_ap.open(*rec)
            if inner == 23:
                response += plain
            elif inner == 21:
                break
    except TimeoutError:
        pass
    sock.close()
    result["outcome"] = "handshake complete"
    result["response_bytes"] = len(response)
    return result


if __name__ == "__main__":
    port, group_name, out = int(sys.argv[1]), sys.argv[2], sys.argv[3]
    group = {v: k for k, v in tls13.GROUP_NAMES.items()}[group_name]
    request = (
        b"GET /statement.json HTTP/1.1\r\nHost: localhost\r\n"
        b"Authorization: Bearer LAB-ONLY-TOKEN-7f3c9a\r\nConnection: close\r\n\r\n"
    )
    outcome = run(port, group, request)
    with open(out, "w") as handle:
        json.dump(outcome, handle, indent=2)
    print(json.dumps({k: v for k, v in outcome.items() if k != "x25519_private"}))
