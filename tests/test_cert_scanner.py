# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Focused offline certificate scanner and projection tests."""

from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
from hashlib import sha256
from pathlib import Path

import pytest

from qureddy.cli._render import _render_bundle
from qureddy.core.certificate import CertificateObservation
from qureddy.core.errors import CertificateParseError
from qureddy.core.models import ObservationType
from qureddy.output.cbom import render_cbom
from qureddy.output.json import render_json
from qureddy.output.nuclei_jsonl import render_nuclei_jsonl
from qureddy.scanners.cert import scanner as scanner_module
from qureddy.scanners.cert.scanner import PINNED_OPENSSL_PATH, scan_certificates
from tests._cbom_fixtures import _build_result

_CERT_FIXTURE = Path(__file__).parent / "fixtures" / "certs" / "self_signed.pem"
_CHAIN_FIXTURE = Path(__file__).parent / "fixtures" / "certs" / "two_cert_chain.pem"


def _openssl() -> str:
    path = shutil.which("openssl") or shutil.which("openssl3")
    if path is None:
        pytest.skip("OpenSSL is required for the certificate fixture")
    return path


def test_certificate_resolver_defaults_to_pinned_runtime(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(Path, "is_file", lambda _path: True)
    monkeypatch.setattr(os, "access", lambda _path, _mode: True)

    assert scanner_module._resolve_openssl(None) == PINNED_OPENSSL_PATH  # noqa: SLF001


def test_certificate_scan_uses_explicit_openssl_injection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    injected = _openssl()
    seen: list[str] = []
    certificate = CertificateObservation(
        subject="CN=Injected",
        issuer="CN=Injected",
        not_before="Jan 1 00:00:00 2026 GMT",
        not_after="Jan 1 00:00:00 2030 GMT",
        serial="01",
        signature_algorithm="sha256WithRSAEncryption",
        public_key_summary="Public-Key: (2048 bit)",
        is_self_signed=True,
        is_post_quantum_signature=False,
        certificate_role="ca",
    )
    monkeypatch.setattr(
        scanner_module,
        "_certificate_pem",
        lambda openssl, _data, _timeout: seen.append(openssl) or "fixture pem",
    )
    monkeypatch.setattr(
        scanner_module,
        "parse_certificate",
        lambda openssl, _pem, timeout_seconds: seen.append(openssl) or certificate,
    )
    monkeypatch.setattr(
        scanner_module,
        "_openssl_version",
        lambda openssl, _timeout: seen.append(openssl) or "injected",
    )

    result = scan_certificates(_CERT_FIXTURE, openssl_path=injected, timeout_seconds=5)

    assert seen
    assert set(seen) == {injected}
    assert result.dependencies[0].path == injected


def test_scan_cert_reads_pem_without_network_claims() -> None:
    result = scan_certificates(_CERT_FIXTURE, openssl_path=_openssl(), timeout_seconds=5)

    assert result.scan.scanner_name == "cert"
    assert result.target.scheme == "cert"
    assert result.target.locator.startswith("cert://")
    assert result.assets[0].protocol == "cert"
    observed = [item for item in result.evidence if item.certificate_record is not None]
    assert len(observed) == 1
    assert observed[0].protocol == "cert"
    assert observed[0].certificate is not None
    assert observed[0].certificate.certificate_role == "ca"
    assert all("network" not in note.lower() for note in observed[0].notes)


def test_certificate_scan_result_projects_through_json_cbom_and_nuclei() -> None:
    result = scan_certificates(_CERT_FIXTURE, openssl_path=_openssl(), timeout_seconds=5)

    json_stream = io.StringIO()
    render_json(result, json_stream)
    json_payload = json.loads(json_stream.getvalue())
    certificate_evidence = next(
        item for item in json_payload["evidence"] if item["certificate"] is not None
    )
    assert certificate_evidence["certificate"]["certificate_role"] == "ca"

    cbom_stream = io.StringIO()
    render_cbom(result, cbom_stream, reproducible=True)
    cbom_payload = json.loads(cbom_stream.getvalue())
    certificate_component = next(
        item
        for item in cbom_payload["components"]
        if item.get("cryptoProperties", {}).get("assetType") == "certificate"
    )
    assert cbom_payload["specVersion"] == "1.7"
    assert certificate_component["cryptoProperties"]["certificateProperties"]["serialNumber"]

    nuclei_stream = io.StringIO()
    render_nuclei_jsonl(result, nuclei_stream)
    nuclei_lines = [json.loads(line) for line in nuclei_stream.getvalue().splitlines()]
    assert len(nuclei_lines) == len(result.findings)
    assert nuclei_lines[0]["type"] == "cert"
    assert nuclei_lines[0]["meta"]["qureddy:evidence_ids"] == [result.findings[0].evidence_ids[0]]
    assert None not in nuclei_lines[0].values()


def test_scan_cert_directory_reads_der_and_pem(tmp_path: Path) -> None:
    pem = tmp_path / "root.pem"
    der = tmp_path / "root.der"
    pem.write_bytes(_CERT_FIXTURE.read_bytes())
    subprocess.run(  # noqa: S603 - fixed local fixture command
        [_openssl(), "x509", "-in", str(pem), "-outform", "DER", "-out", str(der)],
        check=True,
        capture_output=True,
    )

    result = scan_certificates(tmp_path, openssl_path=_openssl(), timeout_seconds=5)

    assert len([item for item in result.evidence if item.certificate_record is not None]) == 2
    assert {
        item.certificate_record.certificate_role
        for item in result.evidence
        if item.certificate_record
    } == {"ca"}


def test_scan_cert_concatenated_pem_keeps_each_certificate_and_bundle_artifact(
    tmp_path: Path,
) -> None:
    result = scan_certificates(_CHAIN_FIXTURE, openssl_path=_openssl(), timeout_seconds=5)

    observed = [item for item in result.evidence if item.certificate_record is not None]
    assert len(observed) == 2
    assert [item.certificate_record.subject for item in observed if item.certificate_record] == [
        "/OU=Domain Control Validated/OU=COMODO SSL Wildcard/CN=*.badssl.com",
        "/C=GB/ST=Greater Manchester/L=Salford/O=COMODO CA Limited/CN=COMODO SSL CA",
    ]

    stream = io.StringIO()
    render_cbom(result, stream, reproducible=True)
    payload = json.loads(stream.getvalue())
    certificates = [
        item
        for item in payload["components"]
        if item.get("cryptoProperties", {}).get("assetType") == "certificate"
    ]
    assert len(certificates) == 2
    assert len({item["bom-ref"] for item in certificates}) == 2

    run_dir = tmp_path / "bundle"
    run_dir.mkdir()
    _render_bundle(result, run_dir, reproducible=True, compact=False)
    certificate_pem = (run_dir / "certificate.pem").read_bytes()
    assert certificate_pem.count(b"-----BEGIN CERTIFICATE-----") == 2
    manifest = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8"))
    artifact = next(item for item in manifest["artifacts"] if item["name"] == "certificate.pem")
    assert artifact["size"] == len(certificate_pem)
    assert artifact["sha256"] == sha256(certificate_pem).hexdigest()


def test_scan_cert_directory_keeps_each_certificate_in_bundle(tmp_path: Path) -> None:
    blocks = _CHAIN_FIXTURE.read_text(encoding="ascii").split("-----END CERTIFICATE-----")
    source = tmp_path / "chain"
    source.mkdir()
    for index, block in enumerate(block for block in blocks if "BEGIN CERTIFICATE" in block):
        (source / f"cert-{index}.pem").write_text(
            f"{block}-----END CERTIFICATE-----\n", encoding="ascii"
        )

    result = scan_certificates(source, openssl_path=_openssl(), timeout_seconds=5)
    observed = [item for item in result.evidence if item.certificate_record is not None]
    assert len(observed) == 2

    run_dir = tmp_path / "bundle"
    run_dir.mkdir()
    _render_bundle(result, run_dir, reproducible=True, compact=False)
    assert (run_dir / "certificate.pem").read_text(encoding="ascii").count(
        "-----BEGIN CERTIFICATE-----"
    ) == 2


def test_scan_cert_bundle_excludes_non_certificate_pem_bytes(tmp_path: Path) -> None:
    wrapped = tmp_path / "wrapped.pem"
    wrapped.write_text(
        "prefix\n-----BEGIN PRIVATE KEY-----\nplaceholder\n-----END PRIVATE KEY-----\n"
        + _CHAIN_FIXTURE.read_text(encoding="ascii")
        + "suffix\n",
        encoding="ascii",
    )

    result = scan_certificates(wrapped, openssl_path=_openssl(), timeout_seconds=5)
    run_dir = tmp_path / "bundle"
    run_dir.mkdir()
    _render_bundle(result, run_dir, reproducible=True, compact=False)
    exported = (run_dir / "certificate.pem").read_text(encoding="ascii")
    assert "PRIVATE KEY" not in exported
    assert "prefix" not in exported
    assert "suffix" not in exported


def test_scan_cert_rejects_a_file_without_certificate_blocks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = tmp_path / "not-a-certificate.pem"
    source.write_text("certificate-shaped filename with no PEM block", encoding="ascii")
    monkeypatch.setattr(scanner_module, "_certificate_pem", lambda *_args: "")

    with pytest.raises(CertificateParseError, match=r"no readable X\.509 certificate"):
        scan_certificates(source, openssl_path=_openssl(), timeout_seconds=5)


def test_scan_cert_rejects_an_oversized_certificate_file(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(scanner_module, "_MAX_FILE_BYTES", 0)

    with pytest.raises(CertificateParseError, match=r"no readable X\.509 certificate"):
        scan_certificates(_CERT_FIXTURE, openssl_path=_openssl(), timeout_seconds=5)


def test_scan_cert_records_incomplete_certificate_as_unreadable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    incomplete = CertificateObservation(
        subject="",
        issuer="CN=issuer",
        not_before="Jan 1 00:00:00 2026 GMT",
        not_after="Jan 1 00:00:00 2030 GMT",
        serial="01",
        signature_algorithm="sha256WithRSAEncryption",
        public_key_summary="Public-Key: (2048 bit)",
        is_self_signed=False,
        is_post_quantum_signature=False,
    )
    monkeypatch.setattr(
        scanner_module,
        "parse_certificate",
        lambda _openssl, _pem, timeout_seconds: incomplete,
    )

    with pytest.raises(CertificateParseError, match=r"no readable X\.509 certificate"):
        scan_certificates(_CERT_FIXTURE, openssl_path=_openssl(), timeout_seconds=5)


def test_scan_cert_keeps_valid_blocks_after_a_malformed_block(tmp_path: Path) -> None:
    source = tmp_path / "malformed-then-valid.pem"
    source.write_text(
        "-----BEGIN CERTIFICATE-----\nmalformed\n-----END CERTIFICATE-----\n"
        + _CHAIN_FIXTURE.read_text(encoding="ascii"),
        encoding="ascii",
    )

    result = scan_certificates(source, openssl_path=_openssl(), timeout_seconds=5)
    observed = [item for item in result.evidence if item.certificate_record is not None]
    unreadable = [item for item in result.evidence if item.certificate_record is None]
    assert len(observed) == 2
    assert len(unreadable) == 1
    assert all(item.certificate_record for item in observed)


def test_cbom_emits_each_offline_certificate_with_role_and_serial() -> None:
    first = CertificateObservation(
        subject="CN=Root",
        issuer="CN=Root",
        not_before="Jan 1 00:00:00 2026 GMT",
        not_after="Jan 1 00:00:00 2030 GMT",
        serial="01",
        signature_algorithm="sha256WithRSAEncryption",
        public_key_summary="Public-Key: (2048 bit)",
        is_self_signed=True,
        is_post_quantum_signature=False,
        certificate_role="ca",
        source_path="/certs/root.pem",
    )
    second = first.model_copy(
        update={
            "subject": "CN=Intermediate",
            "issuer": "CN=Root",
            "serial": "02",
            "certificate_role": "intermediate",
            "source_path": "/certs/intermediate.der",
            "is_self_signed": False,
        }
    )
    base = _build_result()
    evidence = tuple(
        base.evidence[0].model_copy(
            update={
                "id": f"ev-{serial}",
                "observation_type": ObservationType.OBSERVED,
                "evidence_type": "tls.cert.signature",
                "certificate_record": certificate,
                "notes": (f"path: {certificate.source_path}",),
            }
        )
        for serial, certificate in (("root", first), ("intermediate", second))
    )
    result = base.model_copy(update={"evidence": evidence, "findings": ()})

    stream = io.StringIO()
    render_cbom(result, stream, reproducible=True)
    payload = json.loads(stream.getvalue())
    certificates = [
        item
        for item in payload["components"]
        if item.get("cryptoProperties", {}).get("assetType") == "certificate"
    ]

    assert {
        item["cryptoProperties"]["certificateProperties"]["serialNumber"] for item in certificates
    } == {"01", "02"}
    roles = {
        next(
            prop["value"]
            for prop in item["properties"]
            if prop["name"] == "qureddy:certificate.role"
        )
        for item in certificates
    }
    assert roles == {"ca", "intermediate"}
