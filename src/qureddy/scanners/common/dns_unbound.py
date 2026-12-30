# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""One live DNS transaction → one private, authenticated Unbound instance.

Keep queries on the selected network path. Only the per-run certificate can
authenticate the loopback listener. Never change the process-wide CA store.
"""

from __future__ import annotations

import os
import shutil
import socket
import ssl
import subprocess
import time
from contextlib import ExitStack, contextmanager
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import TYPE_CHECKING

import dns.exception
import dns.resolver
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from qureddy.core.errors import TargetParseError
from qureddy.scanners.common.dns_resolver import LoopbackResolver, mail_resolver
from qureddy.scanners.common.dns_validator import validator_tls

if TYPE_CHECKING:
    from collections.abc import Iterator

_NAME = "validator.qureddy.invalid"
_LOOPBACK = "127.0.0.1"
# IANA KSK-2024, tag 38696. Review at each root rollover.
# https://data.iana.org/root-anchors/root-anchors.xml
_ROOT_DS = ". IN DS 38696 8 2 683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16"


def _credentials(directory: Path) -> ssl.SSLContext:
    """Pin an ephemeral server certificate exclusively to this transaction."""
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, _NAME)])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(_NAME)]), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    pem = cert.public_bytes(serialization.Encoding.PEM)
    (directory / "server.pem").write_bytes(pem)
    (directory / "server.key").write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return validator_tls(certificate=pem.decode("ascii"))


def _forwarders() -> str:
    """Pass only IP literals to Unbound. A missing forwarder must never enable recursion."""
    servers = dns.resolver.Resolver().nameservers
    addresses = [ip_address(s) for s in servers if isinstance(s, str) and "%" not in s]
    if not addresses:
        raise ValueError("no system DNS servers")
    lines = ["forward-zone:", '    name: "."', "    forward-first: no"]
    lines.extend(f"    forward-addr: {ip}" for ip in addresses)
    return "\n".join(lines)


def _config(port: int, mode: str) -> str:
    """Keep the listener on loopback. Unbound needs both UDP and TCP upstream."""
    forward = "" if mode == "recursive" else _forwarders()
    return f"""server:
    username: ""
    chroot: ""
    directory: ""
    use-syslog: no
    interface: {_LOOPBACK}@{port}
    tls-port: {port}
    tls-service-key: "server.key"
    tls-service-pem: "server.pem"
    prefer-ip4: yes
    do-not-query-localhost: {"no" if forward else "yes"}
    trust-anchor: "{_ROOT_DS}"
    trust-anchor-signaling: no
    harden-dnssec-stripped: yes
    serve-expired: no
    ede: yes
    module-config: "validator iterator"
{forward}
"""


def _ready(process: subprocess.Popen[bytes], port: int, context: ssl.SSLContext) -> None:
    """Authenticate the listener before sending a single domain name."""
    deadline = time.monotonic() + 2
    while process.poll() is None and time.monotonic() < deadline:
        try:
            with (
                socket.create_connection((_LOOPBACK, port), timeout=0.25) as sock,
                context.wrap_socket(sock, server_hostname=_NAME),
            ):
                return
        except ConnectionRefusedError:
            time.sleep(0.02)
    raise OSError("Unbound startup failed")


@contextmanager
def _start(binary: str, mode: str) -> Iterator[LoopbackResolver]:
    """Clean up the listener and its private directory on success, failure or interruption."""
    with TemporaryDirectory(prefix="qureddy-dns-") as tmp:
        directory = Path(tmp)
        context = _credentials(directory)
        with socket.socket() as sock:
            sock.bind((_LOOPBACK, 0))
            port = sock.getsockname()[1]
        (directory / "resolver.conf").write_text(_config(port, mode), encoding="ascii")
        resolver = LoopbackResolver(None, {"validator_name": _NAME, "port": port})
        resolver.validator_context = context
        # Resolve an absolute executable from operator paths. No scan input enters argv.
        with subprocess.Popen(  # noqa: S603
            [binary, "-d", "-p", "-c", "resolver.conf"],
            cwd=directory,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        ) as process:
            try:
                _ready(process, port, context)
                (directory / "server.key").unlink()
                yield resolver
            finally:
                process.terminate()
                try:
                    process.wait(timeout=1)
                except subprocess.TimeoutExpired:
                    process.kill()


@contextmanager
def live_resolver(host: str) -> Iterator[LoopbackResolver | None]:
    """Operator pins, test zones and explicit validators always precede automatic discovery."""
    selected = mail_resolver(host)
    if selected is not None:
        yield selected
        return
    mode = os.environ.get("QUREDDY_DNS_MODE", "auto")
    if mode not in {"auto", "forward", "recursive", "system"}:
        raise TargetParseError("expected QUREDDY_DNS_MODE=auto, forward, recursive or system")
    paths = [*os.get_exec_path(), "/usr/sbin", "/usr/local/sbin", "/opt/homebrew/sbin"]
    binary = shutil.which(
        "unbound", path=os.pathsep.join(p for p in paths if Path(p).is_absolute())
    )
    if mode == "system" or (mode == "auto" and not binary):
        yield None
        return
    if not binary:
        raise TargetParseError("DNSSEC validation requires Unbound or a configured DNS validator")
    with ExitStack() as resources:
        try:
            resolver = resources.enter_context(_start(binary, mode))
        except OSError, ValueError, dns.exception.DNSException:
            raise TargetParseError("could not start the local Unbound DNSSEC validator") from None
        yield resolver
