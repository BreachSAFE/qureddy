# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Focused offline certificate scanner and projection tests."""

from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
from hashlib import sha256
from pathlib import Path
from unittest.mock import patch

import pytest

from qureddy.cli._render import _render_bundle
from qureddy.core.certificate import CertificateDetails
from qureddy.core.errors import CertificateParseError
from qureddy.core.models import Evidence, ObservationType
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
    assert path is not None, "OpenSSL is required for the certificate fixture"
    return path


def test_certificate_resolver_defaults_to_pinned_runtime(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(Path, "is_file", lambda _path: True)
    monkeypatch.setattr(os, "access", lambda _path, _mode: True)

    assert scanner_module._resolve_openssl(None) == PINNED_OPENSSL_PATH  # noqa: SLF001


def test_certificate_scan_uses_explicit_openssl_injection() -> None:
    """Both version discovery and the X.509 parser must receive the injected binary."""
    injected = _openssl()
    with (
        patch.object(
            scanner_module, "probe_version", wraps=scanner_module.probe_version
        ) as version,
        patch.object(
            scanner_module, "parse_certificate", wraps=scanner_module.parse_certificate
        ) as parse,
    ):
        result = scan_certificates(_CERT_FIXTURE, openssl_path=injected, timeout_seconds=5)

    version.assert_called_once_with(injected, timeout_seconds=5)
    parse.assert_called_once_with(injected, _CERT_FIXTURE.read_text().strip(), timeout_seconds=5)
    assert result.dependencies[0].path == injected


def test_scan_cert_reads_pem_without_network_claims() -> None:
    result = scan_certificates(_CERT_FIXTURE, openssl_path=_openssl(), timeout_seconds=5)

    assert result.scan.scanner_name == "cert"
    assert result.target.scheme == "cert"
    assert result.target.locator.startswith("cert://")
    assert result.assets[0].protocol == "cert"
    observed = [item for item in result.evidence if item.certificate is not None]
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

    assert len([item for item in result.evidence if item.certificate is not None]) == 2
    assert {item.certificate.certificate_role for item in result.evidence if item.certificate} == {
        "ca"
    }


def test_scan_cert_concatenated_pem_keeps_each_certificate_and_bundle_artifact(
    tmp_path: Path,
) -> None:
    result = scan_certificates(_CHAIN_FIXTURE, openssl_path=_openssl(), timeout_seconds=5)

    observed = [item for item in result.evidence if item.certificate is not None]
    assert len(observed) == 2
    # OpenSSL and LibreSSL format distinguished names differently. The ordered
    # serial numbers identify these certificates independently of presentation.
    assert [item.certificate.serial_number for item in observed if item.certificate] == [
        "BE004269D7587957103C04E7AA4ED8B2",
        "6EBAF08F7983FA9DE1B26F96FC6E98BF",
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
    certificate_pem = (run_dir / "certificates.pem").read_bytes()
    assert certificate_pem.count(b"-----BEGIN CERTIFICATE-----") == 2
    manifest = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8"))
    artifact = next(item for item in manifest["artifacts"] if item["name"] == "certificates.pem")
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
    observed = [item for item in result.evidence if item.certificate is not None]
    assert len(observed) == 2

    run_dir = tmp_path / "bundle"
    run_dir.mkdir()
    _render_bundle(result, run_dir, reproducible=True, compact=False)
    assert (run_dir / "certificates.pem").read_text(encoding="ascii").count(
        "-----BEGIN CERTIFICATE-----"
    ) == 2


def test_scan_cert_bundle_excludes_non_certificate_pem_bytes(tmp_path: Path) -> None:
    wrapped = tmp_path / "wrapped.pem"
    # A real ephemeral key must never be copied from mixed input to a bundle.
    key = subprocess.run(  # noqa: S603 -- local OpenSSL, fixed argv.
        [_openssl(), "ecparam", "-name", "prime256v1", "-genkey", "-noout"],
        check=True,
        capture_output=True,
        timeout=10,
    ).stdout
    wrapped.write_bytes(b"prefix\n" + key + _CHAIN_FIXTURE.read_bytes() + b"suffix\n")

    with pytest.raises(CertificateParseError, match=r"no readable X\.509 certificate"):
        scan_certificates(wrapped, openssl_path=_openssl(), timeout_seconds=5)

    # A rejected file can still appear beside a readable one in a directory scan.
    public = tmp_path / "public.pem"
    public.write_bytes(_CERT_FIXTURE.read_bytes())
    result = scan_certificates(tmp_path, openssl_path=_openssl(), timeout_seconds=5)
    assert len(result.evidence) == 2
    (rejected,) = [item for item in result.evidence if item.certificate is None]
    assert rejected.observation_type is ObservationType.NOT_TESTABLE
    assert "expected only public certificate blocks" in " ".join(rejected.notes)
    run_dir = tmp_path / "bundle"
    run_dir.mkdir()
    _render_bundle(result, run_dir, reproducible=True, compact=False)
    exported = (run_dir / "certificates.pem").read_text(encoding="ascii")
    assert exported.strip() == public.read_text(encoding="ascii").strip()
    assert "PRIVATE KEY" not in exported
    assert "prefix" not in exported
    assert "suffix" not in exported


@pytest.mark.parametrize("size", [32, 10 * 1024 * 1024 + 1])
def test_scan_cert_rejects_unreadable_or_oversized_input(tmp_path: Path, size: int) -> None:
    """Exercise the real DER boundary and file size limit without faking the parser."""
    source = tmp_path / "invalid.der"
    with source.open("wb") as stream:
        stream.truncate(size)
    with pytest.raises(CertificateParseError, match=r"no readable X\.509 certificate"):
        scan_certificates(source, openssl_path=_openssl(), timeout_seconds=5)


def test_scan_cert_keeps_valid_blocks_after_a_malformed_block(tmp_path: Path) -> None:
    source = tmp_path / "malformed-then-valid.pem"
    source.write_text(
        "-----BEGIN CERTIFICATE-----\nmalformed\n-----END CERTIFICATE-----\n"
        + _CHAIN_FIXTURE.read_text(encoding="ascii"),
        encoding="ascii",
    )

    result = scan_certificates(source, openssl_path=_openssl(), timeout_seconds=5)
    observed = [item for item in result.evidence if item.certificate is not None]
    unreadable = [item for item in result.evidence if item.certificate is None]
    assert len(observed) == 2
    assert len(unreadable) == 1
    assert all(item.certificate for item in observed)


def test_cbom_emits_each_offline_certificate_with_role_and_serial() -> None:
    first = CertificateDetails(
        subject="CN=Root",
        issuer="CN=Root",
        not_valid_before="2026-01-01T00:00:00+00:00",
        not_valid_after="2030-01-01T00:00:00+00:00",
        serial_number="01",
        signature_algorithm="sha256WithRSAEncryption",
        public_key_algorithm="rsaEncryption",
        public_key_bits=2048,
        is_self_signed=True,
        is_post_quantum_signature=False,
        certificate_role="ca",
        input_kind="directory",
        source_id=sha256(b"/certs/root.pem").hexdigest()[:16],
    )
    second = first.model_copy(
        update={
            "subject": "CN=Intermediate",
            "serial_number": "02",
            "source_id": sha256(b"/certs/intermediate.der").hexdigest()[:16],
            "certificate_role": "intermediate",
            "is_self_signed": False,
        }
    )
    base = _build_result()
    evidence = tuple(
        Evidence(
            id=f"ev-{cert.serial_number}",
            asset_id=base.assets[0].id,
            protocol="cert",
            observation_type=ObservationType.OBSERVED,
            evidence_type="tls.cert.signature",
            source="qureddy.scanners.cert",
            algorithm=cert.signature_algorithm,
            certificate=cert,
        )
        for cert in (first, second)
    )
    result = _build_result(*evidence).model_copy(update={"findings": ()})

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


def test_offline_same_role_certificates_have_distinct_refs(tmp_path: Path) -> None:
    """Two observed leaves in one source must have separate CBOM graph nodes."""
    source = tmp_path / "bundle.pem"
    leaf = _CHAIN_FIXTURE.read_text().split("-----END CERTIFICATE-----", 1)[0]
    source.write_text((leaf + "-----END CERTIFICATE-----\n") * 2)
    result = scan_certificates(source, openssl_path=_openssl(), timeout_seconds=5)
    stream = io.StringIO()
    render_cbom(result, stream, reproducible=True)
    payload = json.loads(stream.getvalue())
    certs = [
        component
        for component in payload["components"]
        if component.get("cryptoProperties", {}).get("assetType") == "certificate"
    ]
    assert len({cert["bom-ref"] for cert in certs}) == 2
    assert all(cert["evidence"]["occurrences"] for cert in certs)
