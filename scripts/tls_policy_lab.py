# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Correlate local TLS receipts with two independent QuReddy listener scans.

Run through run-tls-policy-lab.sh. Only the driver can choose the loopback
targets. Each connection carries at most one synthetic request.
"""

from __future__ import annotations

import hashlib
import json
import os
import socket
import ssl
import subprocess
from contextlib import contextmanager
from dataclasses import asdict, dataclass, replace
from http import HTTPStatus
from http.client import HTTPResponse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Iterator
    from typing import Any

OUT = Path("/out")
EDGE = "X25519MLKEM768"
ORIGIN = "MLKEM1024"
LOOPBACK = "127.0.0.1"
WRONG_NAME = "other.invalid"
HOSTNAME_MISMATCH = 62
SELF_SIGNED = 18
EXPIRED = 10


@dataclass(frozen=True)
class Endpoint:
    """The certificate is the sole trust anchor for this local listener."""

    port: int
    cert: Path
    group: str

    def client(self) -> ssl.SSLContext:
        """Restrict verification to the test identity and the required group."""
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_verify_locations(cafile=self.cert)
        ctx.set_groups(self.group)
        return ctx


@dataclass(frozen=True)
class Receipt:
    """One side of a completed HTTP exchange on a single TLS connection."""

    request: str
    role: str
    source: int
    destination: int
    protocol: str
    group: str
    cipher: str
    resumed: bool
    status: int


receipts: list[Receipt] = []


def record(tls: ssl.SSLSocket, request: str, role: str, status: int) -> None:
    """Orient ports in the request direction at both ends of each hop."""
    src, dst = tls.getsockname()[1], tls.getpeername()[1]
    if tls.server_side:
        src, dst = dst, src
    protocol, group, cipher, reused = tls.version(), tls.group(), tls.cipher(), tls.session_reused
    if not cipher or not group or not protocol or reused is None:
        raise RuntimeError("TLS connection metadata missing")
    receipts.append(Receipt(request, role, src, dst, protocol, group, cipher[0], reused, status))


def fetch(
    target: Endpoint,
    ctx: ssl.SSLContext,
    request: str,
    *,
    role: str = "client",
    name: str = "localhost",
    session: ssl.SSLSession | None = None,
) -> ssl.SSLSession:
    """Make a verified request and keep a resumption ticket in memory only."""
    with (
        socket.create_connection((LOOPBACK, target.port), timeout=5) as sock,
        ctx.wrap_socket(sock, server_hostname=name, session=session) as tls,
    ):
        tls.sendall(f"GET /{request} HTTP/1.0\r\nHost: localhost\r\n\r\n".encode("ascii"))
        with HTTPResponse(tls) as response:
            response.begin()
            response.read()
            record(tls, request, role, response.status)
        if tls.session is None:
            raise RuntimeError("Missing TLS session")
        return tls.session


def handler(origin: Endpoint | None) -> type[BaseHTTPRequestHandler]:
    """Only the gateway forwards requests. Never take an upstream URL from HTTP."""

    class LabHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            """Count delivery only after the HTTP handler sees the request."""
            request = self.path.removeprefix("/")
            if request not in {"full", "resume", "upstream-name"}:
                self.send_error(HTTPStatus.NOT_FOUND)
                return
            status = HTTPStatus.NO_CONTENT
            if origin:
                name = WRONG_NAME if request == "upstream-name" else "localhost"
                try:
                    fetch(origin, origin.client(), request, role="gateway-out", name=name)
                except ssl.SSLCertVerificationError as error:
                    verify_failure(request, "gateway-out", error, HOSTNAME_MISMATCH)
                    status = HTTPStatus.BAD_GATEWAY
            record(self.connection, request, "gateway-in" if origin else "origin", status)
            self.send_response_only(status)
            self.send_header("Content-Length", "0")
            self.end_headers()

    return LabHandler


def identity(
    cert: Path, key: Path, *, expired: bool, openssl: str = "/opt/openssl/bin/openssl"
) -> None:
    """Issue an explicit end-entity certificate for this loopback service."""
    validity = (
        ["-not_before", "20200101000000Z", "-not_after", "20200102000000Z"]
        if expired
        else ["-days", "1"]
    )
    command = [openssl, "req", "-x509", "-newkey", "ML-DSA-87", "-noenc"]
    command.extend(["-keyout", str(key), "-out", str(cert), "-subj", "/CN=localhost"])
    for extension in (
        "subjectAltName=DNS:localhost,IP:127.0.0.1",
        "basicConstraints=critical,CA:FALSE",
        "keyUsage=critical,digitalSignature",
        "extendedKeyUsage=serverAuth",
    ):
        command.extend(["-addext", extension])
    subprocess.run(  # noqa: S603 - image binary and lab-owned temporary paths
        command + validity,
        check=True,
        capture_output=True,
        timeout=10,
    )


@contextmanager
def listener(
    root: Path, label: str, group: str, *, origin: Endpoint | None = None, expired: bool = False
) -> Iterator[Endpoint]:
    """Use separate short-lived identities in the container's memory filesystem."""
    cert, key = root / f"{label}.crt", root / f"{label}.key"
    identity(cert, key, expired=expired)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.set_groups(group)
    ctx.load_cert_chain(cert, key)
    key.unlink()
    with serve(ctx, origin) as port:
        yield Endpoint(port, cert, group)


@contextmanager
def serve(ctx: ssl.SSLContext, origin: Endpoint | None = None) -> Iterator[int]:
    """Keep a loopback socket bound while the lab or the documentation CLI uses it."""
    with ThreadingHTTPServer((LOOPBACK, 0), handler(origin)) as server:
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        thread = Thread(target=server.serve_forever, args=(0.05,), daemon=True)
        thread.start()
        try:
            yield server.server_port
        finally:
            server.shutdown()
            thread.join()


def verify_failure(
    request: str, role: str, error: ssl.SSLCertVerificationError, expected: int
) -> None:
    """Distinguish the intended verification error from a generic outage."""
    if error.verify_code != expected:
        raise error
    event = {"request": request, "role": role, "code": expected, "reason": error.verify_message}
    with (OUT / "rejections.jsonl").open("a") as stream:
        print(json.dumps(event), file=stream)
    print(f"{request:16} {role} rejected peer ({error.verify_code}) {error.verify_message}")


def blocked(
    target: Endpoint, ctx: ssl.SSLContext, request: str, code: int, name: str = "localhost"
) -> None:
    """A client rejection must leave both HTTP handlers idle."""
    before = len(receipts)
    try:
        fetch(target, ctx, request, name=name)
    except ssl.SSLCertVerificationError as error:
        verify_failure(request, "client", error, code)
    else:
        raise RuntimeError(f"{request} passed certificate verification")
    if len(receipts) != before:
        raise RuntimeError(f"{request} reached HTTP")


def matched(sent: Receipt, received: Receipt, peer: Endpoint) -> bool:
    """The request direction and TLS parameters must agree for either HTTP outcome."""
    return (
        sent.destination == peer.port
        and sent.protocol == "TLSv1.3"
        and sent.group == peer.group
        and sent == replace(received, role=sent.role)
    )


def outcome(rows: list[Receipt], edge: Endpoint, origin: Endpoint, request: str) -> str:
    """Require a matching sender and receiver for each leg of the same request."""
    actors = {row.role: row for row in rows}
    if len(actors) != len(rows) or set(actors) != {"client", "gateway-in", "gateway-out", "origin"}:
        return "unresolved"
    for sender, receiver, target, reuse in (
        ("client", "gateway-in", edge, request == "resume"),
        ("gateway-out", "origin", origin, False),
    ):
        sent = actors[sender]
        if sent.request != request or sent.resumed != reuse or sent.status != HTTPStatus.NO_CONTENT:
            return "unresolved"
        if not matched(sent, actors[receiver], target):
            return "unresolved"
    return "delivered"


def exercise(edge: Endpoint, origin: Endpoint, expired: Endpoint) -> None:
    """Compare a new connection, ticket reuse and four trust failures."""
    client = edge.client()
    session = None
    for request in ("full", "resume"):
        start = len(receipts)
        session = fetch(edge, client, request, session=session)
        rows = receipts[start:]
        if outcome(rows, edge, origin, request) != "delivered":
            raise RuntimeError(f"Unmatched HTTP delivery: {rows}")
        partial = [row for row in rows if row.role != "origin"]
        if outcome(partial, edge, origin, request) != "unresolved":
            raise RuntimeError("Missing origin receipt counted as delivery")
        print(f"{request:16} {edge.group} → {origin.group}  HTTP 204  four receipts matched")
    print("Incomplete receipt set → unresolved")
    check_rejections(edge, client, origin, expired)
    with (OUT / "receipts.jsonl").open("x") as stream:
        for row in receipts:
            print(json.dumps(asdict(row)), file=stream)


def check_rejections(
    edge: Endpoint, client: ssl.SSLContext, origin: Endpoint, expired: Endpoint
) -> None:
    """Reject invalid identities at the client and on the gateway's outgoing connection."""
    blocked(edge, client, "client-name", HOSTNAME_MISMATCH, WRONG_NAME)
    blocked(edge, replace(edge, cert=origin.cert).client(), "client-trust", SELF_SIGNED)
    blocked(expired, expired.client(), "expired", EXPIRED)
    start = len(receipts)
    fetch(edge, client, "upstream-name")
    gateway, response = receipts[start:]
    if (gateway.role, response.role, response.request) != ("gateway-in", "client", "upstream-name"):
        raise RuntimeError("Unexpected HTTP receipt after rejection")
    if response.status != HTTPStatus.BAD_GATEWAY or not matched(response, gateway, edge):
        raise RuntimeError("Missing matching gateway and client 502 responses")
    print("upstream-name    HTTP 502 at gateway · no origin HTTP request")


def verify_scan(output: Path, target: Endpoint) -> dict[str, str | int]:
    """Require a measured group, explicit rejection and a verified local identity."""
    data = json.loads((output / "scan.json").read_text())
    rows = data["evidence"]
    states = {c["state"] for c in data["coverage"]}
    if data["scan"]["status"] != "completed" or states != {"complete"}:
        raise RuntimeError(f"{output.name} scan coverage incomplete")
    if data["target"]["port"] != target.port or data["target"]["host"] != LOOPBACK:
        raise RuntimeError("Scan target differs from lab listener")
    groups = {
        (r["protocol_version"], r["negotiated_group"])
        for r in rows
        if r["observation_type"] == "negotiated"
    }
    if groups != {("TLSv1.3", target.group)}:
        raise RuntimeError(f"Unexpected TLS selections: {groups}")
    controls = [
        (r["observation_type"], r["failure_category"])
        for r in rows
        if r["probe_role"] == "classical_control" and r["expected_group"] == "X25519"
    ]
    if controls != [("not_offered", None)]:
        raise RuntimeError(f"Missing explicit rejection of X25519 alone: {controls}")
    check_identity(rows, target)
    return verify_score(output, data["summary"]["quscore"], target)


def check_identity(rows: list[dict[str, Any]], target: Endpoint) -> None:
    """Bind trust and name verification to this listener's exact public certificate."""
    fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert(target.cert.read_text())).hexdigest()
    if not any(
        r.get("tls_chain_error") == 0
        and r.get("tls_name_matches") is True
        and r.get("tls_reference_name") == "localhost"
        and r["certificate"]["sha256_fingerprint"] == fingerprint
        for r in rows
    ):
        raise RuntimeError(f"Unverified identity on port {target.port}")


def verify_score(
    output: Path, score: dict[str, str | int], target: Endpoint
) -> dict[str, str | int]:
    """Compare the native grade, score and scope with the CycloneDX export."""
    cbom = json.loads((output / "scan.cdx.json").read_text())
    props = {p["name"]: p["value"] for p in cbom["metadata"]["properties"]}
    if score["status"] != "assessed" or not score["rating"]:
        raise RuntimeError(f"{output.name} lacks an assessed score")
    for field, suffix in (("score", ""), ("rating", "_rating"), ("scope", "_scope")):
        if props["qureddy:scan.quscore" + suffix] != str(score[field]):
            raise RuntimeError(f"{output.name} CBOM differs on {field}")
    (pdf,) = output.glob("*.pdf")
    if not pdf.read_bytes().startswith(b"%PDF-"):
        raise RuntimeError(f"Missing PDF header in {pdf.name}")
    print(f"{output.name:16} {score['score']} {score['rating']} ({score['scope']}) · {pdf.name}")
    fields = {key: score[key] for key in ("score", "rating", "scope")}
    return {"port": target.port, "group": target.group, "pdf": pdf.name, **fields}


def scan(target: Endpoint, label: str) -> dict[str, str | int]:
    """Measure the same listener independently of the HTTP requests."""
    output = OUT / label
    print(f"QuReddy TLS scan of {label} on loopback port {target.port}")
    command = ["/usr/local/bin/qureddy", "scan", "tls", f"{LOOPBACK}:{target.port}"]
    command.extend(["--sni", "localhost", "--format", "pdf", "--output-dir", str(output)])
    subprocess.run(  # noqa: S603 - fixed CLI and kernel-assigned loopback port
        [*command, "--timeout", "3"],
        env={**os.environ, "SSL_CERT_FILE": str(target.cert)},
        timeout=120,
        check=True,
        capture_output=True,
    )
    return verify_scan(output, target)


def main() -> None:
    """Keep the listeners alive until both the application and CLI finish."""
    os.umask(0o077)
    with (
        TemporaryDirectory() as work,
        listener(Path(work), "origin", ORIGIN) as origin,
        listener(Path(work), "gateway", EDGE, origin=origin) as edge,
        listener(Path(work), "expired", EDGE, expired=True) as expired,
    ):
        exercise(edge, origin, expired)
        reports = {"gateway": scan(edge, "gateway"), "origin": scan(origin, "origin")}
    (OUT / "summary.json").write_text(json.dumps(reports, indent=2) + "\n")
    print("PASS · 2 deliveries · 4 certificate rejections · 2 verified listener reports")


if __name__ == "__main__":
    main()
