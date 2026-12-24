# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Certificate fetch and parse via the OpenSSL subprocess only.

Promoted from prototype status by ADR 0005
(docs/contributors/adr/0005-cbom-schema-source-of-truth.md). Read-only — no
minting, no key generation, no private key material ever touched.

Rejected approach: the `cryptography` library. Per coding-rules.md §13.1 a
new dependency must replace 50+ lines we'd otherwise write; single-purpose
`openssl x509` flags (-subject/-issuer/-dates/-serial/-pubkey) do this in
under 40 lines with zero new dependencies, and it's the exact pattern
testssl.sh uses in production across years of real-world OpenSSL version
drift (verified: `reference/testssl/testssl.sh` greps confirm this). Thin
wrapper over the binary QuReddy already depends on — nothing new to add.

Kept out of openssl_probe.py (already 436 lines, past the 400-line hard
ceiling, tracked in issue #82) rather than adding to an over-ceiling file.
Still respects coding-rules.md §7: list-form args, shell=False, timeout on
every call, both streams captured, check=False with manual returncode
inspection.

ANTIPATTERN ACCEPTED: cert-verification-skip, because this is a read-only
analysis tool that must be able to observe and report on expired,
self-signed, and otherwise untrusted certificate chains (that's the whole
point — a scanner that refuses to look at a broken cert can't tell the
user it's broken). No trust decision is ever made on this data; nothing
downstream treats an unverified cert as verified.
"""

from __future__ import annotations

import re
import tempfile
from base64 import b64decode
from contextlib import suppress
from hashlib import sha256
from pathlib import Path

from qureddy.core.certificate import CertificateObservation
from qureddy.core.errors import CertificateParseError
from qureddy.core.logging import get_logger
from qureddy.scanners.tls.cert_sig import parse_certificate_signature
from qureddy.scanners.tls.connection import StartTLSMode, build_s_client_args
from qureddy.scanners.tls.openssl_probe.executor import LaunchStatus, raise_for_launch
from qureddy.scanners.tls.openssl_probe.executor import run_openssl as execute

# Backward-compatible alias: scanners use CertificateInfo, core uses CertificateObservation.
CertificateInfo = CertificateObservation

_log = get_logger(__name__)

DEFAULT_TIMEOUT_SECONDS = 30

_CERTIFICATE_PEM = re.compile(
    r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
    re.DOTALL,
)


def _run_openssl(
    args: list[str],
    *,
    event_prefix: str,
    timeout_seconds: int,
    input_text: str | None = None,
) -> str:
    """Shared subprocess.run + exception-mapping for both call shapes below.

    `fetch_certificate_pem` (no stdin, reads a live handshake) and `_x509`
    (PEM piped in via stdin) had identical timeout/missing-binary handling
    duplicated between them — same two exception branches, same log shape,
    only the args and stdin source differed. `event_prefix` keeps each call
    site's log event names distinct ("cert_probe.fetch.*" / "cert_probe.x509.*").

    Raises:
        LocalOpenSSLMissing: `args[0]` does not resolve to an executable.
        LocalOpenSSLBroken: `args[0]` exists but cannot be launched (e.g. a
            non-executable file / Windows WinError 193). Previously this
            OSError was uncaught and crashed the scan.

    On timeout, returns "" rather than raising — a hung connection is not
    a local-dependency problem, it's a target-side condition the caller
    already has failure categories for.
    """
    _log.info(f"{event_prefix}.start", args=args, timeout_seconds=timeout_seconds)
    outcome = execute(args, timeout_seconds=timeout_seconds, stdin_input=input_text)
    if outcome.timed_out:
        _log.warning(f"{event_prefix}.timeout", args=args, timeout_seconds=timeout_seconds)
        return ""
    if outcome.launch is not LaunchStatus.OK:
        _log.error(f"{event_prefix}.openssl_unlaunchable", openssl_path=args[0])
    raise_for_launch(outcome, args[0])
    _log.info(
        f"{event_prefix}.complete",
        return_code=outcome.returncode,
        stdout=outcome.stdout,
        stderr=outcome.stderr,
    )
    return outcome.stdout


def certificate_blocks(pem: str) -> list[str]:
    """Split the captured chain into individual PEM inputs in wire order."""
    return _CERTIFICATE_PEM.findall(pem) or ([pem] if pem else [])


def fetch_certificate_pem(
    openssl_path: str,
    host: str,
    port: int,
    sni: str | None,
    *,
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS,
    starttls: StartTLSMode | None = None,
    group: str | None = None,
) -> str:
    """Fetch the peer-presented certificate chain as PEM text.

    The blocks retain OpenSSL's wire order: leaf first, followed by any
    intermediates and an optional root. Analysis mode leaves verification
    disabled so expired, self-signed, and otherwise untrusted chains remain
    observable.

    Issue #1473: TLS 1.2-only endpoints may reject a default ClientHello that
    advertises TLS 1.3. When the initial fetch returns no certificates, retry
    with an explicit ``-tls1_2`` constraint so the CBOM is never empty for a
    reachable endpoint that simply lacks TLS 1.3 support.

    Raises:
        LocalOpenSSLMissing: `openssl_path` does not resolve to an executable.

    On timeout, returns "" (same as "no certificate observed") — see
    `_run_openssl`.
    """
    # The default ClientHello omits some groups accepted by the explicit probes.
    options = ("-showcerts", "-groups", group) if group else ("-showcerts",)
    args = build_s_client_args(
        openssl_path,
        host,
        port,
        sni,
        extra=options,
        starttls=starttls,
    )
    stdout = _run_openssl(args, event_prefix="cert_probe.fetch", timeout_seconds=timeout_seconds)
    certificates = [match.group(0).strip() for match in _CERTIFICATE_PEM.finditer(stdout)]
    if certificates:
        return "\n".join(certificates)
    # TLS 1.2 fallback: endpoint may have rejected TLS 1.3 ClientHello (#1473).
    _log.info("cert_probe.fetch.tls12_fallback", host=host, port=port)
    tls12_options = (*options, "-tls1_2")
    tls12_args = build_s_client_args(
        openssl_path,
        host,
        port,
        sni,
        extra=tls12_options,
        starttls=starttls,
    )
    stdout = _run_openssl(
        tls12_args, event_prefix="cert_probe.fetch.tls12", timeout_seconds=timeout_seconds
    )
    certificates = [match.group(0).strip() for match in _CERTIFICATE_PEM.finditer(stdout)]
    return "\n".join(certificates)


def _x509(
    openssl_path: str, pem: str, *args: str, timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS
) -> str:
    """One `openssl x509 -noout <args>` call against in-memory PEM text.

    Raises:
        LocalOpenSSLMissing: `openssl_path` does not resolve to an executable.

    On timeout, returns "" — see `_run_openssl`.
    """
    full_args = [openssl_path, "x509", "-noout", *args]
    return _run_openssl(
        full_args, event_prefix="cert_probe.x509", timeout_seconds=timeout_seconds, input_text=pem
    ).strip()


def _is_self_signed(
    openssl_path: str,
    pem: str,
    subject: str,
    issuer: str,
    *,
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS,
) -> bool | None:
    """True iff the certificate is both self-issued AND self-signed — issue #224.

    Equal subject/issuer DNs prove only "self-issued" — a certificate can have
    a matching subject and issuer while being signed by a completely different
    key (confirmed live: a real cert with subject==issuer=='CN=Same Name' whose
    signature was created by a separate issuer key; `openssl verify
    -check_ss_sig` correctly rejects it, exit code 2, "certificate signature
    failure"). DN equality is used here only as a cheap precondition to decide
    whether the expensive cryptographic check below is worth running — the
    verdict comes from the check, never from the DN comparison alone.

    `openssl verify -check_ss_sig` needs the cert as a real file (both
    `-CAfile` and the cert-to-verify argument), not stdin, unlike `_x509`'s
    pattern — a securely-created temp file is written and removed in `finally`.

    A subprocess timeout resolves to `None` (verification unavailable), while a
    nonzero exit resolves to `False` (verification completed and rejected). A
    launch failure (missing / unlaunchable openssl)
    is different: it is a local-dependency problem, so it now propagates as the
    typed exit-3 error instead of being silently swallowed as `False` — issue
    #374, which is exactly the security bug the old blanket `except OSError`
    masked (a broken local toolchain would make every cert look not-self-signed).
    The tri-state result preserves the distinction for downstream consumers.
    """
    if not subject or subject != issuer:
        return False
    cert_path: str | None = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", suffix=".pem", delete=False) as f:
            f.write(pem)
            cert_path = f.name
        args = [openssl_path, "verify", "-check_ss_sig", "-CAfile", cert_path, cert_path]
        outcome = execute(args, timeout_seconds=timeout_seconds)
    finally:
        if cert_path is not None:
            with suppress(OSError):
                Path(cert_path).unlink()
    raise_for_launch(outcome, openssl_path)
    if outcome.timed_out:
        return None
    return outcome.returncode == 0


def _x509_value(
    openssl_path: str,
    pem: str,
    flag: str,
    prefix: str,
    timeout_seconds: int,
) -> str:
    """Read one scalar x509 field and remove OpenSSL's field prefix."""
    return (
        _x509(openssl_path, pem, flag, timeout_seconds=timeout_seconds).removeprefix(prefix).strip()
    )


def _certificate_dates(openssl_path: str, pem: str, timeout_seconds: int) -> tuple[str, str]:
    """Read the not-before and not-after fields from one x509 call."""
    dates = _x509(openssl_path, pem, "-dates", timeout_seconds=timeout_seconds)
    values = {
        name: next(
            (line.removeprefix(prefix) for line in dates.splitlines() if line.startswith(prefix)),
            "",
        )
        for name, prefix in (("before", "notBefore="), ("after", "notAfter="))
    }
    return values["before"], values["after"]


# Anchored to a whole ``-text`` line (leading indent + trailing space only),
# same discipline as cert_sig.SIGNATURE_ALGORITHM. #344 item 3: an unanchored
# ``.search`` would also match a ``Public Key Algorithm: …`` string smuggled
# into a subject/issuer DN (printed on the ``Subject:`` line, which precedes the
# real ``Subject Public Key Info`` block, so it would win the first match). The
# real field is always the entire content of its own line; requiring that closes
# the DN-injection gap uniformly rather than by ordering luck.
_PUBLIC_KEY_ALGORITHM = re.compile(
    r"^[^\S\r\n]*Public Key Algorithm:[^\S\r\n]*(?P<alg>[A-Za-z0-9._-]+)[^\S\r\n]*$",
    re.MULTILINE,
)
# "Public-Key: (2048 bit)" — the size is the same line the summary already keeps.
_PUBLIC_KEY_BITS = re.compile(
    r"^[^\S\r\n]*Public-Key:[^\S\r\n]*\((?P<bits>\d+)[^\S\r\n]*bit\)[^\S\r\n]*$",
    re.MULTILINE,
)
_PUBLIC_KEY_PEM = re.compile(
    r"-----BEGIN PUBLIC KEY-----(?P<body>.*?)-----END PUBLIC KEY-----",
    re.DOTALL,
)
_AUTHORITY_KEY_IDENTIFIER = re.compile(
    r"^[^\S\r\n]*X509v3 Authority Key Identifier:(?:[ ]+critical)?[^\S\r\n]*$"
    r"\n^[^\S\r\n]*(?:keyid:[ ]*)?(?P<keyid>[0-9A-Fa-f:]+)[^\S\r\n]*$",
    re.MULTILINE,
)
_BASIC_CONSTRAINTS = re.compile(
    r"^[^\S\r\n]*X509v3 Basic Constraints:(?:[ ]+critical)?[^\S\r\n]*$"
    r"\n^[^\S\r\n]*(?P<value>[^\r\n]+)$",
    re.MULTILINE,
)


def _certificate_text_details(
    openssl_path: str, pem: str, timeout_seconds: int
) -> tuple[str, str, bool, str | None, int | None, str | None]:
    """Read signature and public-key details from the x509 text output.

    Returns the CA/issuer signature algorithm, the free-text public-key summary line, the
    PQ-signature flag, (#313) the structured subject public key algorithm + size in bits,
    and the X.509 Authority Key Identifier. Optional fields stay None when the ``-text``
    output has no matching line rather than guessing.
    """
    text = _x509(openssl_path, pem, "-text", timeout_seconds=timeout_seconds)
    cert_sig = parse_certificate_signature(text)
    # Anchor to line-start (#344 item 3): a bare ``"Public-Key:" in line``
    # substring test would also catch the token smuggled into a DN value.
    public_key_line = next(
        (line for line in text.splitlines() if line.strip().startswith("Public-Key:")), ""
    )
    algorithm_match = _PUBLIC_KEY_ALGORITHM.search(text)
    bits_match = _PUBLIC_KEY_BITS.search(text)
    authority_key_match = _AUTHORITY_KEY_IDENTIFIER.search(text)
    return (
        cert_sig.raw_algorithm or "UNKNOWN",
        public_key_line.strip() or "UNKNOWN",
        cert_sig.is_post_quantum,
        algorithm_match.group("alg") if algorithm_match else None,
        int(bits_match.group("bits")) if bits_match else None,
        authority_key_match.group("keyid").upper() if authority_key_match else None,
    )


def _certificate_is_ca(openssl_path: str, pem: str, timeout_seconds: int) -> bool | None:
    """Read Basic Constraints separately to preserve the existing parser seam shape."""
    text = _x509(openssl_path, pem, "-text", timeout_seconds=timeout_seconds)
    constraints_match = _BASIC_CONSTRAINTS.search(text)
    if constraints_match is None:
        return None
    ca_match = re.search(
        r"(?:^|,\s*)CA\s*:\s*(TRUE|FALSE)(?:$|,)",
        constraints_match.group("value"),
        re.IGNORECASE,
    )
    return None if ca_match is None else ca_match.group(1).upper() == "TRUE"


def _certificate_role(
    *, subject: str, issuer: str, is_self_signed: bool | None, is_ca: bool | None
) -> str | None:
    """Classify a certificate from Basic Constraints and issuer identity."""
    if is_ca is None:
        return None
    if not is_ca:
        return "leaf"
    if subject == issuer or is_self_signed is True:
        return "ca"
    return "intermediate"


def _public_key_sha256(openssl_path: str, pem: str, timeout_seconds: int) -> str | None:
    """Hash the certificate's DER SubjectPublicKeyInfo, not the certificate."""
    public_key = _x509(openssl_path, pem, "-pubkey", timeout_seconds=timeout_seconds)
    match = _PUBLIC_KEY_PEM.search(public_key)
    if match is None:
        return None
    try:
        der = b64decode("".join(match.group("body").split()), validate=True)
    except ValueError:
        return None
    return sha256(der).hexdigest()


def parse_certificate(
    openssl_path: str, pem: str, *, timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS
) -> CertificateInfo:
    """Parse a PEM certificate using single-purpose `openssl x509` flags only — no `-text` full-dump parsing except the one field (signature algorithm) with no dedicated flag, same as testssl.sh.

    Raises:
        CertificateParseError: `pem` is empty. Reviewer-flagged bug: on an empty PEM,
            every `-noout` call below returns "", so subject == issuer ==
            "" and is_self_signed silently comes out True — a failed
            fetch must not look identical to a genuine self-signed cert.
            Callers check `if pem:` before calling this (see cli.py); this
            guard exists so the function is correct even if a future
            caller doesn't.

    Issue #253: each of the five `_x509` calls below defaulted to its own
    30-second timeout regardless of what the caller's own `--timeout`
    requested (`fetch_certificate_pem` threaded it correctly; this
    function didn't) — up to 150s in this stage alone on a slow/hanging
    local OpenSSL. `timeout_seconds` is now threaded through every call.
    """
    if not pem.strip():
        msg = "cannot parse empty certificate PEM"
        raise CertificateParseError(msg)
    subject = _x509_value(openssl_path, pem, "-subject", "subject=", timeout_seconds)
    issuer = _x509_value(openssl_path, pem, "-issuer", "issuer=", timeout_seconds)
    not_before, not_after = _certificate_dates(openssl_path, pem, timeout_seconds)
    serial = _x509_value(openssl_path, pem, "-serial", "serial=", timeout_seconds)
    (
        sig_alg,
        pubkey_summary,
        is_post_quantum,
        pubkey_algorithm,
        pubkey_bits,
        authority_key_identifier,
    ) = _certificate_text_details(openssl_path, pem, timeout_seconds)
    is_ca = _certificate_is_ca(openssl_path, pem, timeout_seconds)
    public_key_sha256 = _public_key_sha256(openssl_path, pem, timeout_seconds)
    is_self_signed = _is_self_signed(
        openssl_path, pem, subject, issuer, timeout_seconds=timeout_seconds
    )
    return CertificateInfo(
        subject=subject,
        issuer=issuer,
        not_before=not_before,
        not_after=not_after,
        serial=serial,
        signature_algorithm=sig_alg,
        public_key_summary=pubkey_summary,
        public_key_algorithm=pubkey_algorithm,
        public_key_bits=pubkey_bits,
        public_key_sha256=public_key_sha256,
        authority_key_identifier=authority_key_identifier,
        certificate_role=_certificate_role(
            subject=subject, issuer=issuer, is_self_signed=is_self_signed, is_ca=is_ca
        ),
        is_ca=is_ca,
        is_post_quantum_signature=is_post_quantum,
        # Issue #224: subject==issuer proves only "self-issued" — a real
        # cryptographic signature check (_is_self_signed) is required to
        # tell that apart from "self-issued but signed by a different key".
        # #217's empty-subject/issuer guard is now subsumed by
        # _is_self_signed's own `if not subject` precondition.
        is_self_signed=is_self_signed,
    )
