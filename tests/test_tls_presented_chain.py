# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""One captured chain → reordered evidence → consistent wire and display positions."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from qureddy.cli._render import _render_projection_files
from qureddy.core.targets import parse_target
from qureddy.output.index import in_wire_order
from qureddy.scanners.tls._evidence import build_asset
from qureddy.scanners.tls._presented_chain import presented_chain
from qureddy.scanners.tls.scanner import TLSScanner, _parse_presented_certificate
from tests._cbom_fixtures import _build_result
from tests.live.test_pure_pq_local import _reserve_port, _wait_for_server
from tests.test_cert_findings import _certificate


def _issue(directory: Path, openssl: str, name: str, parent: str | None) -> None:
    """Generate ephemeral lab material outside the repository."""
    args = [
        openssl,
        "req",
        "-new",
        "-x509",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:P-384" if name == "issuing" else "ec_paramgen_curve:P-256",
        "-noenc",
        "-keyout",
        f"{name}.key",
        "-out",
        f"{name}.pem",
        "-days",
        "2",
        "-subj",
        f"/CN={name}",
        "-addext",
        f"basicConstraints=CA:{'FALSE' if name == 'leaf' else 'TRUE'}",
    ]
    if parent:
        args.extend(["-CA", f"{parent}.pem", "-CAkey", f"{parent}.key"])
    subprocess.run(args, check=True, timeout=10, capture_output=True, cwd=directory)  # noqa: S603


@pytest.mark.parametrize("include_root", [False, True])
def test_served_chain_roundtrip(tmp_path: Path, include_root: bool) -> None:
    openssl = (
        shutil.which("/opt/homebrew/opt/openssl@3.5/bin/openssl")
        or shutil.which("/opt/homebrew/opt/openssl@3/bin/openssl")
        or shutil.which("openssl")
    )
    if not openssl:
        pytest.skip("requires OpenSSL")
    names = ["leaf", "issuing", "root"] if include_root else ["leaf", "issuing"]
    for name, parent in (("root", None), ("issuing", "root"), ("leaf", "issuing")):
        _issue(tmp_path, openssl, name, parent)
    pems = [(tmp_path / f"{name}.pem").read_text() for name in names]
    (tmp_path / "ca.pem").write_text("".join(pems[1:]))
    port = _reserve_port()
    args = [
        openssl,
        "s_server",
        "-accept",
        f"127.0.0.1:{port}",
        "-cert",
        "leaf.pem",
        "-key",
        "leaf.key",
        "-cert_chain",
        "ca.pem",
        "-quiet",
        "-www",
    ]
    target = parse_target(f"127.0.0.1:{port}")
    result = _build_result().model_copy(update={"target": target, "assets": (build_asset(target),)})
    with subprocess.Popen(  # noqa: S603 -- loopback OpenSSL server, fixed arguments.
        args,
        cwd=tmp_path,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    ) as server:
        try:
            _wait_for_server(server, port)
            evidence, findings = TLSScanner._collect_cert_evidence(  # noqa: SLF001
                target=target, asset=build_asset(target), openssl_path=openssl, timeout_seconds=3
            )
        finally:
            server.terminate()
    assert [item.certificate_pem for item in evidence] == [pem.strip() for pem in pems]
    assert evidence[0].certificate_record.public_key_bits == 256
    assert evidence[1].certificate_record.public_key_bits == 384
    # The subject key size must not be attributed to the issuer signature.
    assert evidence[0].key_bits is None
    assert all(f.finding_type != "tls.cert.classical_signature_weak" for f in findings)
    assert sum(f.rule_id == "tls.cert.signature_algorithm" for f in findings) == len(names)
    # Presentation order belongs to the connection, not to the storage layer.
    files = _render_projection_files(
        result.model_copy(update={"evidence": tuple(reversed(evidence)), "findings": findings}),
        reproducible=True,
        compact=False,
    )
    assert files["certificate.pem"] == "".join(pems)
    certs = [item["certificate"] for item in json.loads(files["scan.json"])["evidence"]]
    assert [c["chain"]["wire_index"] for c in certs] == list(range(len(names)))
    assert [c["chain"]["display_index"] for c in certs] == list(reversed(range(len(names))))
    state = "observed" if include_root else "not_observed"
    assert all(c["chain"]["root_status"] == state for c in certs)
    assert json.loads(files["scan.jsonl"].splitlines()[-1])["certificate_chain"] == certs
    rich = files["scan.rich.txt"]
    assert rich.index("chain[1]") < rich.index("chain[0]")
    assert f"Root {state}" in rich
    bom = json.loads(files["scan.cdx.json"])
    cert_assets = [
        c
        for c in bom["components"]
        if c.get("cryptoProperties", {}).get("assetType") == "certificate"
    ]
    assert len({c["bom-ref"] for c in cert_assets}) == len(names)
    assert len(
        {
            c["cryptoProperties"]["certificateProperties"]["fingerprint"]["content"]
            for c in cert_assets
        }
    ) == len(names)
    assert {
        c["cryptoProperties"]["certificateProperties"]["serialNumber"] for c in cert_assets
    } == {c["serial_number"] for c in certs}


def test_unavailable_certificate_parser_keeps_unknown_member() -> None:
    assert _parse_presented_certificate("missing-openssl-fixture", "unreadable", 1) is None


def test_weak_signature_identifies_intermediate_and_preserves_leaf() -> None:
    leaf = _certificate()
    issuer = _certificate(
        subject="CN=Intermediate",
        issuer="CN=External Root",
        certificate_role="intermediate",
        is_ca=True,
        signature_algorithm="sha1WithRSAEncryption",
    )
    records, findings = presented_chain(
        _build_result().assets[0],
        [(leaf, "leaf"), (issuer, "intermediate"), (None, "unreadable")],
        runtime="openssl",
        now=None,
    )
    (weak,) = (
        item for item in findings if item.finding_type == "tls.cert.classical_signature_weak"
    )
    assert "chain[1] CN=Intermediate" in weak.title
    assert "Leaf certificate" not in weak.description
    assert weak.severity.value == "high"
    assert weak.cwe_ids == ("CWE-328",)
    assert weak.evidence_ids == (records[1].id,)
    assert findings[0].rule_id == "tls.cert.signature_algorithm"
    assert findings[0].evidence_ids == (records[0].id,)
    assert records[2].observation_type.value == "not_testable"


def test_chain_sort_leaves_unrelated_and_unreadable_evidence_in_place() -> None:
    """Only positioned members move, even when the middle certificate is unreadable."""
    result = _build_result()
    records, _ = presented_chain(
        result.assets[0],
        [(_certificate(), "leaf"), (None, "unreadable"), (_certificate(serial="02"), "last")],
        runtime="openssl",
        now=None,
    )
    leaf, unreadable, last = records
    other = result.evidence[0]
    shuffled = (last, other, unreadable, leaf)
    report = result.model_copy(update={"evidence": shuffled})
    ordered = in_wire_order(report)
    assert ordered.evidence == (leaf, other, unreadable, last)
    assert report.evidence == shuffled
    assert in_wire_order(ordered) is ordered
