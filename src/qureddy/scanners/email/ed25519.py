# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""RFC 8463 public verification via the packaged OpenSSL 3.5 process boundary."""

from __future__ import annotations

from pathlib import Path
from tempfile import TemporaryDirectory

from qureddy.core.errors import QureddyError, TargetParseError
from qureddy.scanners.tls.openssl_probe.executor import run_openssl
from qureddy.scanners.tls.openssl_probe.resolver import resolve_openssl_path

# RFC 8410 §§3, 4, 10.1. id-Ed25519 has absent parameters and 32 public octets.
_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")
_PUBLIC_SIZE = 32
_SIGNATURE_SIZE = 64


def public_spki(public: bytes) -> bytes:
    """Wrap the raw DNS p= in the same DER structure we inventory and verify."""
    if len(public) != _PUBLIC_SIZE:
        raise ValueError("invalid Ed25519 public key length")
    return _SPKI_PREFIX + public


def verify_ed25519(spki: bytes, signature: bytes, digest: bytes) -> bool:
    """Verify the header digest as a message. Ed25519ph is a different construction."""
    if len(signature) != _SIGNATURE_SIZE:
        return False
    try:
        binary = resolve_openssl_path(None)
    except QureddyError as exc:
        raise TargetParseError("Ed25519 DKIM verification requires OpenSSL 3.5") from exc
    # One-shot pkeyutl needs a known input size. Close each file before launch
    # on Windows. The private directory never contains mail or a private key.
    with TemporaryDirectory(prefix="qureddy-dkim-") as temp:
        folder = Path(temp)
        for filename, data in (("key.der", spki), ("sig", signature), ("hash", digest)):
            (folder / filename).write_bytes(data)
        args = [binary, "pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER"]
        args.extend(("-inkey", str(folder / "key.der")))
        args.extend(("-sigfile", str(folder / "sig"), "-in", str(folder / "hash")))
        result = run_openssl(args, timeout_seconds=5)
    if result.returncode == 0 and result.stdout.strip() == "Signature Verified Successfully":
        return True
    if result.returncode == 1 and result.stdout.strip() == "Signature Verification Failure":
        return False
    raise TargetParseError("OpenSSL could not complete Ed25519 DKIM verification")
