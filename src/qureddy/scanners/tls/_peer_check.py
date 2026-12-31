# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Check the captured leaf and its untrusted issuers without reconnecting."""

from __future__ import annotations

import re
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import TYPE_CHECKING

from qureddy.core.certificate_identity import matches_san
from qureddy.scanners.tls.openssl_probe.executor import run_openssl

if TYPE_CHECKING:
    from datetime import datetime

    from qureddy.core.models import Evidence, ScanTarget
    from qureddy.scanners.tls.openssl_probe.executor import OpenSSLOutcome


_VERIFY_FAILED = 2


def _verify_chain(
    executable: str, leaf: str, issuers: list[str], timeout: int, at: datetime | None
) -> int | None:
    """X509_V_OK = 0. A missing verifier, parse error or timeout leaves trust unknown."""
    args = [executable, "verify", "-purpose", "sslserver"]
    if at is not None:
        args.extend(("-attime", str(int(at.timestamp()))))
    try:
        with TemporaryDirectory(prefix="qureddy-verify-") as directory:
            if issuers:
                # OpenSSL requires a path for -untrusted. The peer never supplies a trust anchor.
                chain = Path(directory) / "untrusted.pem"
                chain.write_text("\n".join(issuers), encoding="ascii")
                args.extend(("-untrusted", str(chain)))
            result = run_openssl(args, timeout_seconds=timeout, stdin_input=leaf + "\n")
    except OSError, UnicodeError:
        return None
    return _verification_error(result)


def _verification_error(result: OpenSSLOutcome) -> int | None:
    """Accept an X.509 error code only from a completed verification failure."""
    if result.returncode == 0 and result.stdout.strip() == "stdin: OK":
        return 0
    if result.returncode == _VERIFY_FAILED:
        match = re.search(r"^error ([1-9]\d*) at \d+ depth lookup:", result.stderr, re.MULTILINE)
        if match:
            return int(match[1])
    return None


def _issuer_pems(rows: list[Evidence]) -> list[str] | None:
    """A missing issuer would change the path passed to OpenSSL."""
    issuers = [r.certificate.pem for r in rows[1:] if r.certificate and r.certificate.pem]
    return issuers if len(issuers) == len(rows) - 1 else None


def checked_leaf(
    rows: list[Evidence], target: ScanTarget, executable: str, timeout: int, at: datetime | None
) -> Evidence:
    """Bind both independent results to the first certificate in this one response."""
    first = rows[0]
    leaf = first.certificate
    if leaf is None or not leaf.pem or not leaf.is_presented_leaf:
        return first
    reference = target.sni or target.host
    issuers = _issuer_pems(rows)
    error = (
        _verify_chain(executable, leaf.pem, issuers, timeout, at) if issuers is not None else None
    )
    return first.model_copy(
        update={
            "tls_reference_name": reference,
            "tls_name_matches": matches_san(leaf.pem, reference),
            "tls_chain_error": error,
        }
    )
