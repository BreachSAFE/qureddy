# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Focused coverage for the canonical projection edge paths."""

from __future__ import annotations

import io

import pytest
from cyclonedx.model.bom import Bom

from qureddy.cli._render import _render
from qureddy.core.algorithm_profile import classify_signature_algorithm
from qureddy.core.certificate import CertificateObservation
from qureddy.core.coverage import CoverageReceipt
from qureddy.core.crypto_metadata import _key_size_strength
from qureddy.core.ids import (
    _asset_fingerprint,
    canonicalize_scan_result,
    require_finding_hash,
)
from qureddy.core.models import (
    Evidence,
    ExternalToolDependency,
    OutputFormat,
    ScanProvenance,
)
from qureddy.core.protocol_identifiers import _tls_cipher_identifiers, _unknown
from qureddy.core.registry_identifiers import RegistryIdentifier
from qureddy.core.vocabulary import (
    AxisStatus,
    CoverageState,
    CryptoClassificationStatus,
    FailureCategory,
    IkeExchangeMode,
    IkeProbeState,
    IkeTransport,
    ObservationType,
    PqcSupport,
)
from qureddy.output.cbom_ike_metadata import add_ike_probe_properties
from qureddy.output.cbom_metadata import _add_coverage_properties, add_scan_target_metadata
from qureddy.output.jsonl_finding import finding_record
from qureddy.output.jsonl_ike import ike_probe_records
from qureddy.output.jsonl_summary import _interpretation_record, summary_record
from qureddy.output.nuclei_jsonl import nuclei_event
from qureddy.output.rich4.index import build_index, short_identifier
from qureddy.output.rich4.render import _dependency_label, render_rich4
from qureddy.output.rich4.styles import outcome_style
from qureddy.scanners.common.evaluation import derive_signals
from qureddy.scanners.common.posture import _ciso_text, _downgrade_axis, build_interpretation
from qureddy.scanners.tls._collection import _legacy_coverage
from qureddy.scanners.tls.legacy_probe import LegacyProtocolResult
from qureddy.scanners.wallet import ethereum
from qureddy.scanners.wallet import scanner as wallet_scanner
from tests.test_output import _build_result


def _rich4_result():
    result = _build_result()
    certificate = CertificateObservation(
        subject="CN=example.com",
        issuer="CN=Example CA",
        not_before="Jan 01 00:00:00 2026 GMT",
        not_after="Jan 01 00:00:00 2027 GMT",
        serial="01",
        signature_algorithm="ecdsa-with-SHA256",
        public_key_summary="id-ecPublicKey (256 bits)",
        public_key_algorithm="id-ecPublicKey",
        public_key_bits=256,
        is_self_signed=False,
        is_post_quantum_signature=False,
    )
    certificate_evidence = result.evidence[0].model_copy(update={"certificate_record": certificate})
    additional = (
        Evidence(
            id="ev-offered",
            asset_id="asset-1",
            evidence_type="tls.legacy.protocol",
            observation_type=ObservationType.OFFERED,
            source="test",
            protocol="tls",
            protocol_version="TLSv1.2",
            runtime="openssl/3.5.8",
        ),
        Evidence(
            id="ev-not-offered",
            asset_id="asset-1",
            evidence_type="tls.legacy.protocol",
            observation_type=ObservationType.NOT_OFFERED,
            source="test",
            protocol="tls",
            protocol_version="TLSv1.1",
            runtime="openssl/3.5.8",
        ),
    )
    interpretation = build_interpretation(result.findings, result.evidence, None)
    scan = result.scan.model_copy(
        update={
            "provenance": ScanProvenance(
                distribution="test", source_revision="abc123", source_dirty=False
            )
        }
    )
    return result.model_copy(
        update={
            "scan": scan,
            "dependencies": (
                *result.dependencies,
                ExternalToolDependency(
                    name="openssl-legacy", failure_category=FailureCategory.LOCAL_OPENSSL_MISSING
                ),
            ),
            "coverage": (
                CoverageReceipt(
                    collector="tls.legacy",
                    runtime="openssl-legacy",
                    scope="TLSv1.2",
                    state=CoverageState.NOT_RUN,
                    reason="skipped_by_request",
                ),
            ),
            "evidence": (certificate_evidence, *result.evidence[1:], *additional),
            "summary": result.summary.model_copy(update={"interpretation": interpretation}),
        }
    )


def test_rich4_full_projection_covers_optional_sections() -> None:
    output = io.StringIO()
    render_rich4(_rich4_result(), output, verbosity=3)
    text = output.getvalue()

    assert "Scan identity" in text
    assert "Assessment" in text
    assert "Collectors" in text
    assert "Certificate" in text
    assert "Evidence ev-" in text
    assert "Finding f-" in text
    assert "source_revision" in text


def test_cli_dispatches_rich4_projection() -> None:
    output = io.StringIO()
    _render(_rich4_result(), OutputFormat.RICH4, 3, stream=output)
    assert "QuReddy Rich4" in output.getvalue()


@pytest.mark.parametrize(
    ("output_format", "marker"),
    [
        (OutputFormat.RICH, "QuReddy Rich4"),
        (OutputFormat.RICH4, "QuReddy Rich4"),
    ],
)
def test_public_rich_names_select_the_intended_renderer(
    output_format: OutputFormat, marker: str
) -> None:
    """The new Rich name and explicit previous-renderer escape hatch stay unambiguous."""
    output = io.StringIO()
    _render(_rich4_result(), output_format, 0, stream=output)
    assert marker in output.getvalue()


def test_rich_compatibility_alias_warns_once(capsys: pytest.CaptureFixture[str]) -> None:
    output = io.StringIO()
    _render(_rich4_result(), OutputFormat.RICH, 0, stream=output)
    assert capsys.readouterr().err.count("--format rich is an alias") == 1


def test_rich4_compacts_inventory_until_verbose() -> None:
    """Default output summarizes noisy evidence; ``-vv`` expands its rows."""
    result = _rich4_result()
    offered = next(
        item for item in result.evidence if item.observation_type is ObservationType.OFFERED
    )
    inventory = tuple(
        offered.model_copy(update={"id": f"ev-algorithm-{index}", "algorithm": algorithm})
        for index, algorithm in enumerate(("AES128-SHA", "AES256-SHA", "CHACHA20", "3DES"))
    )
    result = result.model_copy(update={"evidence": (*result.evidence, *inventory)})
    compact = io.StringIO()
    render_rich4(result, compact, verbosity=0)
    expanded = io.StringIO()
    render_rich4(result, expanded, verbosity=2)
    assert "use -vv for rows" in compact.getvalue()
    assert "+2 more" in compact.getvalue()
    assert "use -vv for rows" not in expanded.getvalue()


def test_rich4_index_rejects_duplicate_and_broken_links() -> None:
    result = _build_result()
    with pytest.raises(ValueError, match="duplicate"):
        build_index(result.model_copy(update={"assets": (result.assets[0], result.assets[0])}))
    broken = result.findings[0].model_copy(update={"evidence_ids": ("missing",)})
    with pytest.raises(ValueError, match="unresolved"):
        build_index(result.model_copy(update={"findings": (broken,)}))


def test_jsonl_ike_summary_preserves_typed_probe_rows() -> None:
    result = _rich4_result()
    ike = result.evidence[0].model_copy(
        update={
            "protocol": "ike",
            "evidence_type": "ike.mode.ikev2",
            "observation_type": ObservationType.OBSERVED,
            "ike_exchange_mode": IkeExchangeMode.IKEV2,
        }
    )
    summary = summary_record(
        result.model_copy(
            update={
                "target": result.target.model_copy(update={"scheme": "ike"}),
                "evidence": (ike,),
            }
        )
    )
    assert "ike_probes" in summary
    assert ike_probe_records(result.model_copy(update={"evidence": (ike,)}))


def test_identity_guardrails_cover_noncanonical_records() -> None:
    result = _build_result()
    with pytest.raises(ValueError, match="not canonicalized"):
        require_finding_hash(result.findings[0])
    canonical = canonicalize_scan_result(result)
    assert canonical.findings[0].finding_hash is not None
    assert require_finding_hash(canonical.findings[0]) == canonical.findings[0].finding_hash


def test_canonical_identity_rejects_conflicting_child_hashes() -> None:
    result = _build_result()
    with pytest.raises(ValueError, match="conflicting identity_hash"):
        canonicalize_scan_result(
            result.model_copy(
                update={
                    "evidence": (result.evidence[0].model_copy(update={"identity_hash": "0" * 64}),)
                }
            )
        )
    with pytest.raises(ValueError, match="conflicting finding_hash"):
        canonicalize_scan_result(
            result.model_copy(
                update={
                    "findings": (result.findings[0].model_copy(update={"finding_hash": "0" * 64}),)
                }
            )
        )
    assert _asset_fingerprint(result.assets[0]) == "1"


def test_crypto_and_registry_unknown_paths_are_explicit() -> None:
    assert _key_size_strength(classify_signature_algorithm("ECDSA"), 256) == 128
    assert _key_size_strength(classify_signature_algorithm("unknown"), 256) is None
    assert _tls_cipher_identifiers("UNKNOWN-CIPHER")
    assert _unknown("opaque-wire-name").namespace == "unknown"
    with pytest.raises(ValueError, match="context delimiter"):
        RegistryIdentifier(namespace="iana", value="bad;value")


def test_cbom_and_console_preserve_coverage_and_ike_probe_metadata() -> None:
    result = _rich4_result()
    ike = result.evidence[0].model_copy(
        update={
            "protocol": "ike",
            "evidence_type": "ike.mode.ikev2",
            "observation_type": ObservationType.OBSERVED,
            "ike_exchange_mode": IkeExchangeMode.IKEV2,
            "transport": IkeTransport.UDP,
            "probe_state": IkeProbeState.FAILED,
            "attempt_number": 2,
            "return_code": 1,
            "duration_ms": 12,
            "probe_identity": "ike-probe-1",
        }
    )
    ike_result = result.model_copy(update={"evidence": (ike,)})
    bom = Bom()
    add_scan_target_metadata(bom, result)
    _add_coverage_properties(bom, result)
    add_ike_probe_properties(bom, ike_result, reproducible=False)
    properties = {item.name for item in bom.metadata.properties}
    assert "qureddy:scan.coverage" in properties
    assert "qureddy:ike.ikev2.duration_ms" in properties

    output = io.StringIO()
    render_rich4(result, output)
    assert "Collectors" in output.getvalue()
    assert (
        _legacy_coverage(
            LegacyProtocolResult("-tls1", "TLSv1", True, (), probe_incomplete=False), "openssl"
        ).state
        is CoverageState.COMPLETE
    )
    assert (
        _legacy_coverage(
            LegacyProtocolResult("-tls1", "TLSv1", True, ("AES128-SHA",), probe_incomplete=True),
            "openssl",
        ).state
        is CoverageState.PARTIAL
    )
    assert (
        _legacy_coverage(
            LegacyProtocolResult("-tls1", "TLSv1", False, (), probe_incomplete=True), "openssl"
        ).state
        is CoverageState.FAILED
    )


def test_nuclei_and_jsonl_optional_fields_are_projected() -> None:
    result = _build_result()
    finding = result.findings[0].model_copy(
        update={
            "algorithm": "X25519MLKEM768",
            "classical_security_level": 128,
            "classification_status": CryptoClassificationStatus.CLASSIFIED,
            "ike_exchange_mode": IkeExchangeMode.IKEV2,
            "ike_exchange_modes": (IkeExchangeMode.IKEV1_MAIN, IkeExchangeMode.IKEV2),
            "transport": IkeTransport.UDP,
            "probe_state": IkeProbeState.FAILED,
            "attempt_number": 2,
            "return_code": 1,
            "duration_ms": 12,
            "probe_identity": "ike-probe-1",
            "references": ("https://example.invalid/rule",),
            "remediation": "upgrade",
        }
    )
    nuclei_result = result.model_copy(
        update={
            "target": result.target.model_copy(update={"host": "192.0.2.1", "subject": "CN=test"}),
            "findings": (finding,),
        }
    )
    metadata = nuclei_event(nuclei_result, finding).meta
    assert metadata is not None
    assert metadata["qureddy:ike_exchange_mode"] == "ikev2"
    assert metadata["qureddy:target_subject"] == "CN=test"
    assert finding_record(nuclei_result, finding)["ip"] == "192.0.2.1"


def test_rich4_optional_branches_and_style_contracts() -> None:
    result = _rich4_result()
    finding = result.findings[0].model_copy(update={"cwe_ids": ("CWE-327", "CWE-757")})
    with_cwe = result.model_copy(update={"findings": (finding, *result.findings[1:])})
    output = io.StringIO()
    render_rich4(with_cwe, output, verbosity=3, min_severity=finding.severity)
    assert "CWE-327" in output.getvalue()
    assert short_identifier(None) == "—"
    assert _dependency_label(ExternalToolDependency(name="tool"), ()) == "tool/unavailable"
    assert outcome_style(AxisStatus.NOT_TESTABLE) == "yellow"
    assert outcome_style(PqcSupport.HYBRID_OBSERVED) == "bold green"
    assert outcome_style("unknown") == ""


def test_remaining_projection_guardrails_and_posture_branches(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    result = _rich4_result()
    interpretation = result.summary.interpretation
    assert interpretation is not None
    display = interpretation.display.model_construct(
        overall_status=interpretation.display.overall_status,
        quantum_protection=interpretation.display.quantum_protection,
        future_quantum_risk=interpretation.display.future_quantum_risk,
        current_hygiene=interpretation.display.current_hygiene,
        evaluation=None,
    )
    no_evaluation = interpretation.model_copy(update={"display": display})
    no_eval_result = result.model_copy(
        update={"summary": result.summary.model_copy(update={"interpretation": no_evaluation})}
    )
    assert _interpretation_record(no_eval_result) is None
    broken = result.evidence[0].model_copy(update={"asset_id": "missing"})
    with pytest.raises(ValueError, match="missing asset"):
        build_index(result.model_copy(update={"evidence": (broken,)}))
    output = io.StringIO()
    no_interpretation = result.summary.model_copy(update={"interpretation": None})
    render_rich4(result.model_copy(update={"summary": no_interpretation}), output, verbosity=3)
    assert "Interpretation" not in output.getvalue()
    assert _dependency_label(
        ExternalToolDependency(name="tool"),
        (
            CoverageReceipt(
                collector="tool", runtime="tool", scope="runtime", state=CoverageState.NOT_RUN
            ),
        ),
    ).startswith("tool/not-run")
    axes = interpretation.axes
    assert _ciso_text(axes, ("tls13_not_offered",), False)[0].startswith("TLS 1.3")
    assert (
        _downgrade_axis(
            derive_signals([], []), transport_unavailable=False, pqc_unavailable=True
        ).value
        == "not_applicable"
    )

    # Skip the RPC call and let the wallet scanner build the offline observations.
    offline = ethereum.AccountFacts(error="offline")
    monkeypatch.setattr(ethereum, "fetch", lambda address, *, timeout_seconds: offline)
    monkeypatch.setattr(
        wallet_scanner, "record_indexer_certificate", lambda builder, host, port: None
    )
    target = result.target.model_copy(
        update={"scheme": "eth", "subject": "0x" + "a" * 40, "locator": "eth://example.com:443"}
    )
    normalized = wallet_scanner.scan_wallet(target)
    assert normalized.target.subject != target.subject
    assert normalized.scan.status == "completed"
    assert normalized.summary.failure_category is None
    assert any(item.evidence_type == "address.encoding" for item in normalized.evidence)
