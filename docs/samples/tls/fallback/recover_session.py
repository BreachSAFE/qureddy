# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Offline recovery of one recorded TLS 1.3 session from a capture and one scalar.

Inputs: a packet capture, a TCP stream index and a 32-byte X25519 private key.
Every other value comes from the capture. The script checks that the scalar
matches the public share on the wire, rebuilds the key schedule, writes an
NSS key log for Wireshark and prints the decrypted application records.

    python recover_session.py capture.pcapng 1 <x25519-private-hex> [keylog-out]
"""

from __future__ import annotations

import subprocess
import sys

import tls13
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

PORTS = ("4443", "4444")


def follow(capture: str, stream: int) -> tuple[bytes, bytes]:
    """Return (client bytes, server bytes) for one TCP stream via tshark."""
    args = ["tshark", "-n", "-r", capture, "-q", "-z", f"follow,tcp,raw,{stream}"]
    for port in PORTS:
        args += ["-d", f"tcp.port=={port},tls"]
    text = subprocess.run(args, capture_output=True, text=True, check=True).stdout
    client, server = b"", b""
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or any(c not in "0123456789abcdef" for c in stripped):
            continue
        if line.startswith("\t"):
            server += bytes.fromhex(stripped)
        else:
            client += bytes.fromhex(stripped)
    return client, server


def show(label: str, value: bytes) -> None:
    text = value.hex() if len(value) <= 64 else f"{value[:12].hex()}...{value[-32:].hex()}"
    print(f"  {label:<34} {len(value):>4} bytes  {text}")


def main() -> int:
    capture, stream, scalar_hex = sys.argv[1], int(sys.argv[2]), sys.argv[3]
    keylog_path = sys.argv[4] if len(sys.argv) > 4 else None
    client_stream, server_stream = follow(capture, stream)
    c_records = tls13.split_records(client_stream)
    s_records = tls13.split_records(server_stream)

    client_hello, server_hello = c_records[0][1], s_records[0][1]
    client_random = client_hello[6:38]
    c_group, c_share = tls13.hello_key_share(client_hello, server=False)
    s_group, s_share = tls13.hello_key_share(server_hello, server=True)

    print(f"1. Public values read from the capture (TCP stream {stream})")
    print(
        f"  selected group                     {tls13.GROUP_NAMES.get(s_group, hex(s_group))} (0x{s_group:04x})"
    )
    show("client key_share", c_share)
    show("server key_share", s_share)

    scalar = X25519PrivateKey.from_private_bytes(bytes.fromhex(scalar_hex))
    public = scalar.public_key().public_bytes_raw()
    print("\n2. The one value from outside the capture: the client X25519 private key")
    show("X25519(private, base point)", public)
    client_x25519 = c_share[-32:]
    if public != client_x25519:
        print("  MISMATCH: this scalar is not the discrete log of the client share")
        return 2
    print("  matches the X25519 share in the ClientHello")

    x_secret = scalar.exchange(X25519PublicKey.from_public_bytes(s_share[-32:]))
    print("\n3. X25519 shared secret = X25519(client private, server public share)")
    show("X25519 shared secret", x_secret)
    if s_group == tls13.GROUP_X25519MLKEM768:
        print(
            "  The key schedule input for this group is 64 bytes: ML-KEM secret || X25519 secret."
        )
        print(
            f"  The capture holds the {len(s_share) - 32}-byte ML-KEM ciphertext. The 32-byte ML-KEM secret stays unknown."
        )

    transcript = client_hello + server_hello
    hs = tls13.handshake_secret(x_secret)
    c_hs = tls13.RecordKeys(tls13.derive(hs, "c hs traffic", transcript))
    s_hs = tls13.RecordKeys(tls13.derive(hs, "s hs traffic", transcript))
    print("\n4. Handshake keys from the TLS 1.3 key schedule (HKDF-SHA384)")
    show("handshake secret", hs)
    show("server handshake traffic secret", s_hs.secret)
    show("server AES-256-GCM key", s_hs.key)
    show("server IV", s_hs.iv)

    pending, finished_at = b"", None
    protected = [(i, r) for i, r in enumerate(s_records) if r[0][0] == 23]
    try:
        for position, (index, (header, body)) in enumerate(protected):
            _, plain = s_hs.open(header, body)
            messages, pending = tls13.split_handshake(pending + plain)
            for message in messages:
                if message[0] == 20:
                    expected = tls13.finished_mac(s_hs.secret, transcript)
                    assert expected == message[4:], "Finished MAC mismatch"
                    finished_at = position
                transcript += message
            if finished_at is not None:
                break
    except InvalidTag:
        print("\n5. Decryption of the first protected server record")
        print("  AES-256-GCM authentication tag REJECTED.")
        print("  The X25519 secret alone does not produce this session's keys.")
        return 1
    print("\n5. Server handshake flight decrypted")
    print("  server Finished MAC verified with the derived keys")

    master = tls13.master_secret(hs)
    c_ap = tls13.RecordKeys(tls13.derive(master, "c ap traffic", transcript))
    s_ap = tls13.RecordKeys(tls13.derive(master, "s ap traffic", transcript))
    print("\n6. Application traffic keys")
    show("master secret", master)
    show("client application traffic secret", c_ap.secret)
    show("client AES-256-GCM key", c_ap.key)
    show("server application traffic secret", s_ap.secret)
    show("server AES-256-GCM key", s_ap.key)

    print("\n7. Recorded application data, decrypted offline")
    client_protected = [r for r in c_records if r[0][0] == 23]
    c_hs.open(*client_protected[0])  # client Finished
    for header, body in client_protected[1:]:
        inner, plain = c_ap.open(header, body)
        if inner == 23:
            print("  client -> server")
            for line in plain.decode(errors="replace").splitlines():
                print(f"    {line}")
    for _, (header, body) in protected[finished_at + 1 :]:
        inner, plain = s_ap.open(header, body)
        if inner == 23:
            print("  server -> client")
            for line in plain.decode(errors="replace").splitlines():
                print(f"    {line}")

    if keylog_path:
        rnd = client_random.hex()
        with open(keylog_path, "w") as handle:
            handle.write(f"CLIENT_HANDSHAKE_TRAFFIC_SECRET {rnd} {c_hs.secret.hex()}\n")
            handle.write(f"SERVER_HANDSHAKE_TRAFFIC_SECRET {rnd} {s_hs.secret.hex()}\n")
            handle.write(f"CLIENT_TRAFFIC_SECRET_0 {rnd} {c_ap.secret.hex()}\n")
            handle.write(f"SERVER_TRAFFIC_SECRET_0 {rnd} {s_ap.secret.hex()}\n")
        print(f"\n8. Key log for Wireshark written to {keylog_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
