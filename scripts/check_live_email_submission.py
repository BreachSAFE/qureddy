# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Check submission with a temporary CA and a real SMTP service on loopback.

    CLI → aiosmtpd → compare SMTP verbs and negotiated TLS with the JSON report
    Invalid inputs → no connection
    Unavailable TLS or unverified server → no transport grade

Run from the checkout with
uv run --locked --extra smtp-lab --extra dev python scripts/check_live_email_submission.py
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import ssl
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from email.message import EmailMessage
from email.policy import SMTP as SMTP_POLICY
from email.utils import make_msgid
from pathlib import Path
from tempfile import TemporaryDirectory

from aiosmtpd.handlers import Sink
from aiosmtpd.smtp import SMTP
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from qureddy.core.models import ScanResult
from qureddy.output.cbom import build_cbom_payload

_PEM = serialization.Encoding.PEM
_TARGET_FAILED = 2
_USAGE = 4
_CASES = (
    ("starttls", 0),
    ("implicit", 0),
    ("plaintext", _TARGET_FAILED),
    ("untrusted", _TARGET_FAILED),
    ("wrong-host", _TARGET_FAILED),
    ("offline", _USAGE),
    ("path", _USAGE),
    ("piped", _USAGE),
    ("invalid-brackets", _USAGE),
)


def _certificate(
    name: str, key: ec.EllipticCurvePrivateKey, issuer: ec.EllipticCurvePrivateKey
) -> x509.Certificate:
    """Issue one short-lived CA or server certificate with a distinct DNS identity."""
    now = datetime.now(UTC)
    root = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Submission lab root")])
    subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, name)])
    builder = (
        x509.CertificateBuilder()
        .subject_name(root if key is issuer else subject)
        .issuer_name(root)
        .serial_number(x509.random_serial_number())
        .public_key(key.public_key())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(x509.BasicConstraints(ca=key is issuer, path_length=None), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer.public_key()), critical=False
        )
    )
    if key is issuer:
        usage = x509.KeyUsage(False, False, False, False, False, True, True, False, False)
        builder = builder.add_extension(usage, critical=True)
    else:
        names = x509.SubjectAlternativeName([x509.DNSName(name)])
        builder = builder.add_extension(names, critical=False)
    return builder.sign(issuer, hashes.SHA256())


def _server_context(folder: Path, case: str) -> ssl.SSLContext:
    """Keep the trust store local to the CLI child. Remove the temporary key after loading."""
    issuer = ec.generate_private_key(ec.SECP256R1())
    trust = ec.generate_private_key(ec.SECP256R1()) if case == "untrusted" else issuer
    root = _certificate("root", trust, trust)
    (folder / "ca.pem").write_bytes(root.public_bytes(_PEM))
    key = ec.generate_private_key(ec.SECP256R1())
    leaf = _certificate("wrong.test" if case == "wrong-host" else "localhost", key, issuer)
    chain = folder / "server.pem"
    private = key.private_bytes(
        _PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    chain.write_bytes(leaf.public_bytes(_PEM) + private)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(chain)
    chain.unlink()
    return context


class _Transcript(logging.Handler):
    """Read only command verbs and TLS metadata from the running SMTP server."""

    def __init__(self, starttls: ssl.SSLContext | None) -> None:
        super().__init__()
        self.starttls = starttls
        self.connections: list[SMTP] = []
        self.verbs: list[bytes] = []
        self.negotiated: tuple[str, str] | None = None

    def connect(self) -> SMTP:
        """Count accepted sessions before TLS, including rejected handshakes."""
        server = SMTP(Sink(), hostname="localhost", tls_context=self.starttls, timeout=5)
        self.connections.append(server)
        return server

    def emit(self, record: logging.LogRecord) -> None:
        """Keep inbound command verbs separate from outgoing SMTP replies."""
        if record.msg != "%r >> %r" or not isinstance(record.args, tuple):
            return
        line = record.args[1]
        if not isinstance(line, bytes):
            raise TypeError("Expected SMTP command bytes")
        self.verbs.append(line.partition(b" ")[0].upper())
        transport = self.connections[-1].transport
        if transport and (tls := transport.get_extra_info("ssl_object")):
            self.negotiated = tls.version(), tls.cipher()[0]


def _piped_message() -> bytes:
    message = EmailMessage(policy=SMTP_POLICY)
    message["From"] = "sender@submission.test"
    message["Message-ID"] = make_msgid(domain="submission.test")
    message.set_content("This input must stay local.")
    return message.as_bytes()


def _invoke(folder: Path, case: str, target: str) -> subprocess.CompletedProcess[bytes]:
    # No inherited inbox, profile, resolver configuration or mail credentials.
    env = {key: value for key, value in os.environ.items() if not key.startswith("QUREDDY_")}
    env.update(
        SSL_CERT_FILE=str(folder / "ca.pem"), SSL_CERT_DIR=str(folder), XDG_CONFIG_HOME=str(folder)
    )
    if case == "invalid-brackets":
        target = target.replace("localhost", "[127.0.0.1]")
    if case == "path":
        target += "/mailbox"
    args = [sys.executable, "-m", "qureddy", "scan", "email", target, "--format", "json"]
    if case == "offline":
        args.append("--offline")
    message = _piped_message() if case == "piped" else None
    return subprocess.run(  # noqa: S603 -- fixed module and loopback endpoint, no shell.
        args,
        env=env,
        stdin=None if message else subprocess.DEVNULL,
        input=message,
        capture_output=True,
        timeout=15,
        shell=False,
        check=False,
    )


def _verified(payload: bytes, trace: _Transcript, port: int, mode: str) -> bool:
    """Match the reported session to the TLS parameters observed on the server."""
    scan = json.loads(payload)
    print(f"  Verified transport QuScore {scan['summary']['quscore']['score']}")
    (session,) = [
        row["email"]["transport"]
        for row in scan["evidence"]
        if (row.get("email") or {}).get("transport")
    ]
    verbs = [b"EHLO", b"QUIT"]
    if mode == "starttls":
        verbs = [b"EHLO", b"STARTTLS", *verbs]
    return (
        trace.verbs == verbs
        and scan["summary"]["quscore"]["scope"] == "transport"
        and isinstance(scan["summary"]["quscore"]["score"], int)
        and scan["summary"]["quscore"]["peer_validation"] == "pass"
        # A random loopback port does not establish a relay or submission role.
        and session.get("role") is None
        and session["mode"] == mode
        and session.get("starttls_advertised") is (True if mode == "starttls" else None)
        and session["outcome"] == "encrypted"
        and session["receiver_port"] == port
        and session["certificate_validation"] == "pass"
        and trace.negotiated == (session["tls"], session["cipher"])
    )


def _rejected(run: subprocess.CompletedProcess[bytes], trace: _Transcript, case: str) -> bool:
    """Failed connections retain diagnostic coverage without a grade or a session."""
    if run.returncode == _USAGE:
        return not run.stdout and bool(run.stderr) and not trace.verbs
    scan = json.loads(run.stdout)
    summary = scan["summary"]
    if (
        summary["quscore"]["scope"] != "transport"
        or "Postmaster" in summary["interpretation"]["headline"]
        or not summary["failure_category"]
        or summary["quscore"].get("score") is not None
    ):
        return False
    if trace.negotiated or any(
        (row.get("email") or {}).get("transport") for row in scan["evidence"]
    ):
        return False
    if case == "plaintext":
        return trace.verbs in ([b"EHLO"], [b"EHLO", b"QUIT"])
    if case == "wrong-host":
        return trace.verbs == [b"EHLO", b"STARTTLS"]
    return not trace.verbs


def _report_consistent(payload: bytes) -> bool:
    """Transport and the reason shown in documents must survive summary replacement."""
    report = ScanResult.model_validate_json(payload)
    transport = report.target.transport_fields()
    if report.summary.transport_mode != transport["transport_mode"]:
        return False
    if report.summary.starttls_mode != transport.get("starttls_mode"):
        return False
    properties = build_cbom_payload(report)["metadata"]["properties"]
    values = {row["name"]: row["value"] for row in properties}
    if report.summary.failure_category:
        reason = report.coverage[0].reason
        return bool(reason and reason in values["qureddy:scan.quscore_reason"])
    action = values["qureddy:scan.display.evaluation.recommended_action"]
    return "One SMTP connection." in action and "Saved transport" not in action


async def _check(folder: Path, case: str, expected: int) -> bool:
    context = _server_context(folder, case)
    implicit = case in {"implicit", "untrusted", "path"}
    trace = _Transcript(None if implicit or case == "plaintext" else context)
    loop = asyncio.get_running_loop()
    listener = await loop.create_server(
        trace.connect, "127.0.0.1", 0, ssl=context if implicit else None
    )
    logger = logging.getLogger("mail.log")
    logger.setLevel(logging.INFO)
    logger.propagate = False
    logger.addHandler(trace)
    try:
        async with listener:
            port = listener.sockets[0].getsockname()[1]
            target = f"localhost:{port}"
            if implicit:
                target = "smtps://" + target
            run = await asyncio.to_thread(_invoke, folder, case, target)
    finally:
        logger.removeHandler(trace)
    tls = " ".join(trace.negotiated) if trace.negotiated else "no verified session"
    print(f"{case} · exit {run.returncode} · connections {len(trace.connections)} · {tls}")
    if run.returncode != expected or len(trace.connections) != int(expected != _USAGE):
        return False
    if expected != _USAGE and not _report_consistent(run.stdout):
        return False
    if expected:
        return _rejected(run, trace, case)
    return _verified(run.stdout, trace, port, case)


async def main() -> None:
    """Report each result without exposing any client arguments or server responses."""
    with TemporaryDirectory(prefix="qureddy-submission-") as folder:
        failed = [case for case, code in _CASES if not await _check(Path(folder), case, code)]
    if failed:
        raise SystemExit(f"Submission checks failed for {', '.join(failed)}")
    print(f"{len(_CASES)}/{len(_CASES)} verified submission checks passed")


if __name__ == "__main__":
    asyncio.run(main())
