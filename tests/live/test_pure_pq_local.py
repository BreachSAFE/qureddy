# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Real-CLI coverage for OpenSSL servers restricted to one TLS group."""

from __future__ import annotations

import json
import socket
import ssl
import subprocess
import sys
import time
from hashlib import sha256
from pathlib import Path
from typing import Any

import pytest

from tests.live.test_live_targets import _openssl_path


def _reserve_port() -> int:
    """Ask the kernel for an unused loopback TCP port."""
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return int(listener.getsockname()[1])


def _wait_for_server(process: subprocess.Popen[bytes], port: int) -> None:
    """Wait until the local OpenSSL server accepts TCP connections."""
    for _ in range(100):
        if process.poll() is not None:
            pytest.fail(f"openssl s_server exited early with {process.returncode}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                return
        except OSError:
            time.sleep(0.05)
    pytest.fail("openssl s_server did not accept connections within 5 seconds")


def _generate_certificate(
    openssl_path: str, directory: Path, key_algorithm: str
) -> tuple[Path, Path]:
    """Generate an ephemeral leaf certificate for the local TLS endpoint."""
    certificate = directory / "server.crt"
    private_key = directory / "server.key"
    subprocess.run(  # noqa: S603 -- capability-validated OpenSSL, list argv, shell disabled.
        [
            openssl_path,
            "req",
            "-x509",
            "-newkey",
            key_algorithm,
            "-addext",
            "basicConstraints=critical,CA:FALSE",
            "-nodes",
            "-keyout",
            str(private_key),
            "-out",
            str(certificate),
            "-days",
            "1",
            "-subj",
            "/CN=localhost",
        ],
        check=True,
        capture_output=True,
        shell=False,
        timeout=15,
    )
    return certificate, private_key


def _start_server(
    openssl_path: str, port: int, certificate: Path, private_key: Path, group: str
) -> subprocess.Popen[bytes]:
    """Bind only to loopback and restrict negotiation to the selected groups."""
    return subprocess.Popen(  # noqa: S603 -- capability-validated OpenSSL, fixed argv.
        [
            openssl_path,
            "s_server",
            "-accept",
            f"127.0.0.1:{port}",
            "-cert",
            str(certificate),
            "-key",
            str(private_key),
            "-groups",
            group,
            "-www",
            "-quiet",
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        shell=False,
    )


def run_tls_cli(
    openssl_path: str, port: int, bundle: Path | None
) -> subprocess.CompletedProcess[str]:
    """Capture a local CLI run including its real status on a connection failure."""
    return subprocess.run(  # noqa: S603 -- current interpreter, fixed module/argv.
        [
            sys.executable,
            "-m",
            "qureddy",
            "scan",
            "tls",
            f"127.0.0.1:{port}",
            "--openssl",
            openssl_path,
            "--timeout",
            "3",
            *(
                ("--output-dir", str(bundle), "--format", "sarif", "--format", "nuclei")
                if bundle
                else ("--format", "json")
            ),
        ],
        check=False,
        capture_output=True,
        shell=False,
        text=True,
        timeout=60,
    )


def _scan_groups(
    tmp_path: Path, group: str, *, bundle: Path | None = None, key_algorithm: str = "ed25519"
) -> dict[str, Any]:
    """Run the installed CLI against the restricted loopback endpoint."""
    openssl_path = _openssl_path()
    certificate, private_key = _generate_certificate(openssl_path, tmp_path, key_algorithm)
    port = _reserve_port()
    server = _start_server(openssl_path, port, certificate, private_key, group)
    try:
        _wait_for_server(server, port)
        completed = run_tls_cli(openssl_path, port, bundle)
    finally:
        server.terminate()
        try:
            server.wait(timeout=5)
        except subprocess.TimeoutExpired:
            server.kill()
            server.wait(timeout=5)

    assert completed.returncode == 0, completed.stderr
    raw = (bundle / "scan.json").read_text() if bundle else completed.stdout
    payload = json.loads(raw)
    assert isinstance(payload, dict)
    return payload


def test_single_group_certificate_fingerprint(tmp_path: Path) -> None:
    """Capture the same leaf in the persisted PEM and CBOM on a restricted listener."""
    bundle = tmp_path / "bundle"
    payload = _scan_groups(tmp_path, "MLKEM1024", bundle=bundle)
    (leaf,) = (row for row in payload["evidence"] if row["evidence_type"] == "tls.cert.signature")
    assert leaf["observation_type"] == "observed"
    original = (tmp_path / "server.crt").read_text()
    assert (bundle / "certificates.pem").read_text().strip() == original.strip()
    bom = json.loads((bundle / "scan.cdx.json").read_text())
    (certificate,) = (
        item["cryptoProperties"]["certificateProperties"]
        for item in bom["components"]
        if item.get("cryptoProperties", {}).get("assetType") == "certificate"
    )
    assert (
        certificate["fingerprint"]["content"]
        == sha256(ssl.PEM_cert_to_DER_cert(original)).hexdigest()
    )


@pytest.mark.parametrize(
    ("group", "nist_level"),
    [("MLKEM512", 1), ("MLKEM768", 3), ("MLKEM1024", 5)],
)
def test_real_cli_detects_pure_pq_only_endpoint(
    tmp_path: Path,
    group: str,
    nist_level: int,
) -> None:
    """A pure-ML-KEM server must not collapse to the unknown/dead-port result (#521)."""
    payload = _scan_groups(tmp_path, group)
    interpretation = payload["summary"]["interpretation"]
    assert payload["scan"]["status"] == "completed"
    assert payload["summary"]["readiness"] == "quantum_safe"
    assert interpretation["axes"]["pqc_support"] == "pure_pq_observed"
    assert interpretation["axes"]["key_exchange"] == "pure_pq"
    assert interpretation["hndl_exposure"] == "protected"
    assert interpretation["headline"] == "Pure post-quantum key exchange was observed."
    # The restricted group applies to key exchange. The fixture signs with Ed25519.
    (leaf,) = (row for row in payload["evidence"] if row["evidence_type"] == "tls.cert.signature")
    assert leaf["certificate"]["signature_algorithm"].upper() == "ED25519"
    assert interpretation["reason_codes"] == ["pure_pq_observed", "classical_certificate_signature"]
    pure_finding = next(
        finding for finding in payload["findings"] if finding["rule_id"] == "tls.pq.negotiated_pure"
    )
    assert pure_finding["algorithm"] == group
    assert pure_finding["nist_quantum_security_level"] == nist_level
    assert any(
        evidence.get("probe_role") == "pure_pq_coverage"
        and evidence.get("negotiated_group") == group
        for evidence in payload["evidence"]
    )


@pytest.mark.parametrize("group", ["secp256r1", "secp384r1", "secp521r1"])
def test_real_cli_recognizes_suite_only_group(tmp_path: Path, group: str) -> None:
    """A declined X25519 control can coexist with three successful suite probes."""
    payload = _scan_groups(tmp_path, group)
    suites = payload["tls13_ciphersuites"]
    assert len(suites) == 3
    assert all(row["state"] == "accepted" and row["negotiated_group"] == group for row in suites)
    posture = payload["summary"]["interpretation"]
    assert posture["axes"]["key_exchange"] == "classical"
    assert "tls13_not_offered" not in posture["reason_codes"]
    findings = [row for row in payload["findings"] if row["finding_type"] == "tls.kex.classical"]
    assert len(findings) == 1
    assert findings[0]["negotiated_group"] == group
    assert set(findings[0]["evidence_ids"]) <= {row["evidence_id"] for row in suites}
    assert posture["evidence_refs"] == [item["id"] for item in payload["evidence"]]


def test_signature_risk_is_independent_of_hybrid_exchange(tmp_path: Path) -> None:
    """A hybrid exchange with a classical signer has two independent outcomes."""
    bundle = tmp_path / "bundle"
    try:
        payload = _scan_groups(tmp_path, "X25519MLKEM768", bundle=bundle, key_algorithm="rsa:2048")
    finally:
        (tmp_path / "server.key").unlink(missing_ok=True)
    summary = payload["summary"]
    assert summary["interpretation"]["hndl_exposure"] == "protected"
    methods = summary["signature_exposure"]
    assert {row["role"] for row in methods} == {"tls_handshake", "certificate_issuer"}
    assert all(row["status"] == "classical" and row["basis"] == "observed" for row in methods)
    sources = {row["id"]: row for row in payload["evidence"]}
    for method in methods:
        source = sources[method["evidence_id"]]
        if method["role"] == "tls_handshake":
            assert method["algorithm"] == source["handshake_signature"]
            assert "key_bits" not in method
        else:
            assert method["algorithm"] == source["certificate"]["signature_algorithm"]
    rich = " ".join((bundle / "scan.rich.txt").read_text(encoding="utf-8").split())
    assert "Signature methods" in rich
    assert "future quantum forgery risk" in rich
    assert "Signature forgery" in rich
    display = summary["interpretation"]["display"]
    assert "forgery" in display["overall_status"]
    assert "forgery" in display["evaluation"]["summary"]
    assert "forgery" in display["future_quantum_risk"]
    assert "forgery" not in display["evaluation"]["hndl_risk"]
    cbom = json.loads((bundle / "scan.cdx.json").read_bytes())
    props = {p["name"]: p["value"] for p in cbom["metadata"]["properties"]}
    assert props["qureddy:scan.display.overall_status"] == display["overall_status"]
