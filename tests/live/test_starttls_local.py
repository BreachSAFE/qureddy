# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Real CLI coverage for a loopback SMTP STARTTLS upgrade."""

from __future__ import annotations

import json
import socketserver
import ssl
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any, cast

from tests.live.test_live_targets import _openssl_path
from tests.live.test_pure_pq_local import _generate_certificate


class _SMTPStartTLSServer(socketserver.ThreadingTCPServer):
    """Serve SMTP STARTTLS on loopback with one generated certificate."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, context: ssl.SSLContext) -> None:
        super().__init__(("127.0.0.1", 0), _SMTPStartTLSHandler)
        self.context = context


class _SMTPStartTLSHandler(socketserver.StreamRequestHandler):
    """Complete the minimal SMTP exchange required before a TLS handshake."""

    def handle(self) -> None:
        self.request.settimeout(5)
        self.wfile.write(b"220 localhost ESMTP\r\n")
        self.wfile.flush()
        if not self.rfile.readline(1024).upper().startswith(b"EHLO"):
            return
        self.wfile.write(b"250-localhost\r\n250 STARTTLS\r\n")
        self.wfile.flush()
        if not self.rfile.readline(1024).upper().startswith(b"STARTTLS"):
            return
        self.wfile.write(b"220 2.0.0 Ready to start TLS\r\n")
        self.wfile.flush()
        server = cast("_SMTPStartTLSServer", self.server)
        with server.context.wrap_socket(self.request, server_side=True):
            pass


def _protocol_components(payload: dict[str, Any]) -> list[dict[str, Any]]:
    """Return protocol components from one CBOM payload."""
    return [
        component
        for component in payload["components"]
        if component.get("cryptoProperties", {}).get("assetType") == "protocol"
    ]


def test_real_cli_records_loopback_smtp_starttls_identity(tmp_path: Path) -> None:
    """A real SMTP upgrade records negotiation and its transport identity (#1124)."""
    openssl_path = _openssl_path()
    certificate, private_key = _generate_certificate(openssl_path, tmp_path)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificate, private_key)
    output_dir = tmp_path / "scan"

    with _SMTPStartTLSServer(context) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            completed = subprocess.run(  # noqa: S603 -- loopback CLI, fixed argv.
                [
                    sys.executable,
                    "-m",
                    "qureddy",
                    "scan",
                    "tls",
                    f"127.0.0.1:{server.server_address[1]}",
                    "--starttls",
                    "smtp",
                    "--openssl",
                    openssl_path,
                    "--timeout",
                    "3",
                    "--output-dir",
                    str(output_dir),
                ],
                check=False,
                capture_output=True,
                shell=False,
                text=True,
                timeout=120,
            )
        finally:
            server.shutdown()
            thread.join(timeout=5)

    assert completed.returncode == 0, completed.stderr
    scan = json.loads((output_dir / "scan.json").read_text(encoding="utf-8"))
    assert scan["target"]["starttls_mode"] == "smtp"
    for section in ("scan", "summary"):
        assert scan[section]["starttls_mode"] == scan[section]["transport_mode"] == "smtp"
    assert any(
        evidence.get("protocol_version") and evidence.get("cipher_suite")
        for evidence in scan["evidence"]
    )

    cbom = json.loads((output_dir / "scan.cdx.json").read_text(encoding="utf-8"))
    protocol_components = _protocol_components(cbom)
    assert protocol_components
    for component in protocol_components:
        properties = {item["name"]: item["value"] for item in component["properties"]}
        assert properties["qureddy:transport_mode"] == "smtp"
        assert properties["qureddy:starttls_mode"] == "smtp"
