# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Tests for the Rich console output adapter."""

from __future__ import annotations

import io
import re
from datetime import UTC, datetime

import pytest
from rich.table import Table

from qureddy._branding import HEADER
from qureddy.core.certificate import CertificateObservation
from qureddy.core.models import (
    Asset,
    Confidence,
    Evidence,
    FailureCategory,
    Finding,
    ObservationType,
    OpenSSLDependency,
    ProbeCommand,
    ProbeResult,
    ProbeRole,
    Readiness,
    ScanMetadata,
    ScanResult,
    ScanSummary,
    ScanTarget,
    Severity,
)
from qureddy.output.console import render_rich
from qureddy.output.console._inventory import (
    _inventory_summary,
    _runtime,
    cryptographic_inventory_table,
)
from qureddy.output.console._tables import (
    _add_interpretation_rows,
    _finding_crypto_detail,
    _style_ssh_kex,
)
from qureddy.output.console._verdict import (
    _classically_weak_with_pqc_recommendation,
    _compose_headline,
)
from qureddy.scanners.common.posture import build_interpretation

ANSI_ESCAPE = re.compile(r"\x1b\[")


def _build_result(
    *,
    failure_category: FailureCategory | None = None,
    classical_group: str | None = "X25519",
) -> ScanResult:
    """A ScanResult with hybrid + classical evidence and one finding each."""
    target = ScanTarget(
        original_input="example.com",
        host="example.com",
        port=443,
        sni="example.com",
        locator="tls://example.com:443",
    )
    asset = Asset(
        id="asset-1",
        asset_type="tls.endpoint",
        locator=target.locator,
        display_name="example.com:443",
        protocol_version="TLSv1.3",
    )
    hybrid_probe = ProbeResult(
        command=ProbeCommand(
            executable="/opt/homebrew/opt/openssl@3.5/bin/openssl",
            args=(
                "s_client",
                "-connect",
                "example.com:443",
                "-tls1_3",
                "-groups",
                "X25519MLKEM768",
            ),
            timeout_seconds=30,
        ),
        return_code=0,
        stdout_sha256="0" * 64,
        stderr_sha256="0" * 64,
        duration_ms=120,
    )
    classical_probe = ProbeResult(
        command=ProbeCommand(
            executable="/opt/homebrew/opt/openssl@3.5/bin/openssl",
            args=("s_client", "-connect", "example.com:443", "-tls1_3", "-groups", "X25519"),
            timeout_seconds=30,
        ),
        return_code=0,
        stdout_sha256="0" * 64,
        stderr_sha256="0" * 64,
        duration_ms=110,
    )
    hybrid_evidence = Evidence(
        id="ev-hybrid",
        asset_id=asset.id,
        evidence_type="tls.negotiation",
        observation_type=ObservationType.NEGOTIATED,
        source="qureddy.scanners.tls.parse",
        protocol_version="TLSv1.3",
        cipher_suite="TLS_AES_256_GCM_SHA384",
        negotiated_group="X25519MLKEM768",
        probe_result=hybrid_probe,
    )
    classical_evidence = Evidence(
        id="ev-classical",
        asset_id=asset.id,
        evidence_type="tls.negotiation",
        observation_type=ObservationType.NEGOTIATED,
        source="qureddy.scanners.tls.parse",
        protocol_version="TLSv1.3",
        cipher_suite="TLS_AES_256_GCM_SHA384",
        negotiated_group=classical_group,
        probe_result=classical_probe,
    )
    findings = (
        Finding(
            id="f-hybrid",
            asset_id=asset.id,
            evidence_ids=("ev-hybrid",),
            rule_id="tls.hybrid.negotiated_pq",
            finding_type="tls.kex.hybrid",
            title="Hybrid",
            description="d",
            severity=Severity.INFO,
            readiness=Readiness.TRANSITIONAL_HYBRID,
            confidence=Confidence.HIGH,
            protocol_version="TLSv1.3",
            negotiated_group="X25519MLKEM768",
        ),
        Finding(
            id="f-classical",
            asset_id=asset.id,
            evidence_ids=("ev-classical",),
            rule_id="tls.classical.negotiated_x25519",
            finding_type="tls.kex.classical",
            title="Classical control",
            description="d",
            severity=Severity.LOW,
            readiness=Readiness.QUANTUM_VULNERABLE,
            confidence=Confidence.HIGH,
            protocol_version="TLSv1.3",
            negotiated_group="X25519",
        ),
    )
    return ScanResult(
        scan=ScanMetadata(
            scan_id="scan-1",
            started_at=datetime(2026, 4, 26, tzinfo=UTC),
            completed_at=datetime(2026, 4, 26, tzinfo=UTC),
            status="completed",
            total_attempts=2,
        ),
        target=target,
        dependencies=(
            OpenSSLDependency(
                path="/opt/homebrew/opt/openssl@3.5/bin/openssl",
                version="3.5.7",
                supports_tls13_groups=True,
                supports_x25519mlkem768=True,
            ),
        ),
        assets=(asset,),
        evidence=(hybrid_evidence, classical_evidence),
        findings=findings,
        summary=ScanSummary(
            target=target.locator,
            finding_count=2,
            highest_severity=Severity.LOW,
            readiness=Readiness.TRANSITIONAL_HYBRID,
            failure_category=failure_category,
        ),
    )


def _render_to_string(result: ScanResult) -> str:
    buf = io.StringIO()
    render_rich(result, buf)
    return buf.getvalue()


def test_hndl_first_summary_is_rendered_from_canonical_interpretation() -> None:
    result = _build_result()
    interpretation = build_interpretation(result.findings, result.evidence, None)
    result = result.model_copy(
        update={"summary": result.summary.model_copy(update={"interpretation": interpretation})}
    )

    out = _render_to_string(result)

    assert "Future Harvest-Now, Decrypt-Later Risk (HNDL):" in out
    assert "Protected by observed post-quantum key exchange, but a classical downgrade" in out
    assert "Evaluation: TLS hybrid post-quantum protection" in out
    assert "Protection: Hybrid post-quantum protection observed" in out
    assert "Hardening:  Protocol hardening is required" in out


def test_offered_evidence_without_probe_result_does_not_crash_renderer() -> None:
    """SSH-style offered records are inventory evidence, not probe attempts."""
    result = _build_result().model_copy(
        update={
            "evidence": (
                *_build_result().evidence,
                Evidence(
                    id="ev-offered",
                    asset_id="asset-1",
                    evidence_type="ssh.kex",
                    observation_type=ObservationType.OFFERED,
                    source="qureddy.scanners.ssh.probe",
                    negotiated_group="sntrup761x25519-sha512",
                ),
            )
        }
    )

    out = _render_to_string(result)

    assert "QuReddy" in out


def test_cryptographic_inventory_projects_exact_evidence_and_runtime() -> None:
    result = _build_result()
    evidence = tuple(
        record.model_copy(
            update={
                "runtime": runtime,
            }
        )
        for record, runtime in zip(
            result.evidence,
            ("openssl/3.5.7", "openssl-legacy/1.0.2u"),
            strict=True,
        )
    )
    out = _render_to_string(result.model_copy(update={"evidence": evidence}))

    assert "Cryptographic inventory" in out
    assert "Hybrid negotiated" in out
    assert "Classical fallback" in out
    assert "QU-NEGOTIATED" in out
    assert "key_exchange" in out
    assert "X25519MLKEM768" in out
    assert "X25519" in out
    assert "TLS_AES_256_GCM_SHA384" in out
    assert "openssl/3.5.7" in out
    assert "openssl-legacy/1.0.2u" in out
    assert "Runtime / Evidence" not in out
    assert "ev-hybrid" not in out
    assert out.index("QuReddy scan: tls://example.com:443") < out.index("Scan ID: scan-1")
    assert out.index("Scan ID: scan-1") < out.index("Cryptographic inventory")
    assert out.index("Cryptographic inventory") < out.index("Findings")
    assert out.index("Findings") < out.index("Scan details")
    assert out.index("Scan details") < out.index("Run details")


def test_cryptographic_inventory_skips_unsupported_scanners() -> None:
    result = _build_result()
    wallet_scan = result.scan.model_copy(update={"scanner_name": "wallet"})

    assert cryptographic_inventory_table(result.model_copy(update={"scan": wallet_scan})) is None


def test_cryptographic_inventory_includes_certificate_key_and_signature() -> None:
    result = _build_result()
    certificate = CertificateObservation(
        subject="CN=example.com",
        issuer="CN=Example CA",
        not_before="Jan  1 00:00:00 2026 GMT",
        not_after="Jan  1 00:00:00 2027 GMT",
        serial="01",
        signature_algorithm="ecdsa-with-SHA256",
        public_key_summary="id-ecPublicKey (256 bit)",
        is_self_signed=False,
        is_post_quantum_signature=False,
        public_key_algorithm="id-ecPublicKey",
        public_key_bits=256,
    )
    cert_evidence = Evidence(
        id="ev-certificate",
        asset_id="asset-1",
        evidence_type="tls.cert.signature",
        observation_type=ObservationType.OBSERVED,
        source="qureddy.scanners.tls.certificate",
        algorithm="ecdsa-with-SHA256",
        certificate_record=certificate,
    )

    out = _render_to_string(
        result.model_copy(update={"evidence": (*result.evidence, cert_evidence)})
    )

    assert "QU-CERTIFICATE" in out
    assert "Certificate" in out
    assert "ecdsa-with-SHA256" in out
    assert "id-ecPublicKey (256 bits)" in out


def test_legacy_cipher_coverage_is_summarized_without_key_exchange_rows() -> None:
    evidence = Evidence(
        id="ev-legacy-cipher",
        asset_id="asset-1",
        evidence_type="tls.legacy.cipher",
        observation_type=ObservationType.OFFERED,
        source="qureddy.scanners.tls.legacy",
        protocol_version="TLSv1",
        cipher_suite="DES-CBC3-SHA",
        algorithm="DES-CBC3-SHA",
        negotiated_group="DES-CBC3-SHA",
        runtime="openssl/3.5.7",
    )

    result = _build_result().model_copy(update={"evidence": (*_build_result().evidence, evidence)})
    rows = _inventory_summary(result)

    assert any(
        ref == "QU-OPENSSL-MODERN"
        and surface == "Legacy protocols"
        and dict(details)["protocols"] == "TLSv1"
        for ref, surface, details in rows
    )
    assert any(
        ref == "QU-OPENSSL-MODERN" and dict(details)["cipher_coverage"] == "TLSv1=1"
        for ref, _surface, details in rows
    )
    assert not any(
        field == "key_exchange"
        for ref, _surface, details in rows
        if ref == "QU-OPENSSL-MODERN"
        for field, _ in details
    )


def test_inventory_does_not_inherit_an_unrelated_runtime() -> None:
    result = _build_result()
    evidence = result.evidence[0].model_copy(update={"probe_result": None, "runtime": None})

    assert _runtime(result, evidence) == "unknown"


def test_legacy_protocol_without_cipher_evidence_is_not_reported_as_zero_suites() -> None:
    result = _build_result()
    protocol = Evidence(
        id="ev-legacy-protocol-only",
        asset_id="asset-1",
        evidence_type="tls.legacy.protocol",
        observation_type=ObservationType.OFFERED,
        source="qureddy.scanners.tls.legacy",
        protocol_version="TLSv1",
        runtime="openssl/3.5.7",
    )
    rows = _inventory_summary(result.model_copy(update={"evidence": (protocol,)}))

    legacy_details = next(
        dict(details) for _ref, surface, details in rows if surface == "Legacy protocols"
    )
    assert legacy_details["protocols"] == "TLSv1"
    assert "cipher_coverage" not in legacy_details


def test_rich_title_preserves_bracketed_ipv6_target() -> None:
    """Issue #495: target brackets are data, not Rich markup."""
    locator = "tls://[fe80::1%eth0]:443"
    result = _build_result().model_copy(
        update={"summary": _build_result().summary.model_copy(update={"target": locator})}
    )

    assert locator in _render_to_string(result)


@pytest.mark.parametrize(
    ("group", "expected"),
    [
        ("curve25519-sha256", "curve25519-sha256"),
        ("mlkem768x25519-sha256", "PQ hybrid mlkem768x25519-sha256"),
    ],
)
def test_ssh_key_exchange_label_matches_group_classification(
    group: str,
    expected: str,
) -> None:
    """Issue #534: classical SSH KEX must never receive the PQ-hybrid prefix."""
    result = _build_result().model_copy(
        update={
            "evidence": (
                Evidence(
                    id="ev-ssh-kex",
                    asset_id="asset-1",
                    evidence_type="ssh.kex",
                    observation_type=ObservationType.NEGOTIATED,
                    source="qureddy.scanners.ssh.probe",
                    negotiated_group=group,
                ),
            )
        }
    )

    assert _style_ssh_kex(result).plain == expected


def test_failed_hybrid_probe_headline_does_not_claim_classical_only() -> None:
    result = _build_result().model_copy(
        update={
            "findings": (
                _build_result()
                .findings[0]
                .model_copy(
                    update={
                        "rule_id": "tls.hybrid.probe_failed",
                        "readiness": Readiness.QUANTUM_VULNERABLE,
                    }
                ),
            )
        }
    )
    headline = _compose_headline(
        result,
        Readiness.QUANTUM_VULNERABLE,
        None,
        hybrid_group=None,
        classical_group="X25519",
    )
    assert "unconfirmed" in str(headline)
    assert "classical only" not in str(headline)


class TestSummaryRows:
    """The four new summary rows are present and populated from evidence."""

    def test_protocol_row_present(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("NO_COLOR", "1")
        out = _render_to_string(_build_result())
        assert "protocol" in out
        assert "TLSv1.3" in out


class TestFindingCryptoDetail:
    """The compact Findings crypto cell must not duplicate one value."""

    def test_identical_group_and_algorithm_is_rendered_once(self) -> None:
        finding = Finding(
            id="f-ssh",
            asset_id="asset-ssh",
            evidence_ids=("ev-ssh",),
            rule_id="ssh.kex.hybrid_offered",
            finding_type="ssh.kex.hybrid_offered",
            title="Hybrid KEX",
            description="d",
            severity=Severity.INFO,
            readiness=Readiness.TRANSITIONAL_HYBRID,
            confidence=Confidence.HIGH,
            protocol="ssh",
            negotiated_group="sntrup761x25519-sha512",
            algorithm="sntrup761x25519-sha512",
        )

        assert str(_finding_crypto_detail(finding)) == "sntrup761x25519-sha512"

    def test_distinct_group_and_algorithm_keep_both_values(self) -> None:
        finding = Finding(
            id="f-tls",
            asset_id="asset-tls",
            evidence_ids=("ev-tls",),
            rule_id="tls.kex.hybrid",
            finding_type="tls.kex.hybrid",
            title="Hybrid KEX",
            description="d",
            severity=Severity.INFO,
            readiness=Readiness.TRANSITIONAL_HYBRID,
            confidence=Confidence.HIGH,
            negotiated_group="X25519MLKEM768",
            algorithm="ECDHE",
        )

        assert str(_finding_crypto_detail(finding)) == "X25519MLKEM768 / ECDHE"

    def test_missing_algorithm_does_not_infer_crypto_from_finding_type(self) -> None:
        finding = Finding(
            id="f-legacy",
            asset_id="asset-tls",
            evidence_ids=("ev-tls",),
            rule_id="tls.legacy.protocol_offered",
            finding_type="tls.legacy.protocol_offered",
            title="TLSv1 offered",
            description="d",
            severity=Severity.MEDIUM,
            readiness=Readiness.CLASSICALLY_WEAK,
            confidence=Confidence.HIGH,
        )

        assert str(_finding_crypto_detail(finding)) == "—"

    def test_aggregate_finding_uses_linked_evidence_algorithms(self) -> None:
        finding = Finding(
            id="f-ssh-weak",
            asset_id="asset-ssh",
            evidence_ids=("ev-rc4", "ev-md5"),
            rule_id="ssh.transport.weak",
            finding_type="ssh.transport.weak",
            title="Weak SSH transport",
            description="d",
            severity=Severity.MEDIUM,
            readiness=Readiness.CLASSICALLY_WEAK,
            confidence=Confidence.HIGH,
            protocol="ssh",
        )
        evidence = (
            Evidence(
                id="ev-rc4",
                asset_id="asset-ssh",
                evidence_type="ssh.cipher",
                observation_type=ObservationType.OFFERED,
                source="test",
                algorithm="arcfour",
            ),
            Evidence(
                id="ev-md5",
                asset_id="asset-ssh",
                evidence_type="ssh.mac",
                observation_type=ObservationType.OFFERED,
                source="test",
                algorithm="hmac-md5",
            ),
        )

        assert str(_finding_crypto_detail(finding, evidence)) == "arcfour, hmac-md5"

    def test_cipher_suite_row_present(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("NO_COLOR", "1")
        out = _render_to_string(_build_result())
        assert "cipher_suite" in out
        assert "TLS_AES_256_GCM_SHA384" in out

    def test_hybrid_probe_row_shows_negotiated(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setenv("NO_COLOR", "1")
        result = _build_result()
        interpretation = build_interpretation(result.findings, result.evidence, None)
        result = result.model_copy(
            update={"summary": result.summary.model_copy(update={"interpretation": interpretation})}
        )
        out = _render_to_string(result)
        assert "hybrid_probe" in out
        assert "negotiated" in out
        assert "X25519MLKEM768" in out

    def test_classical_probe_row_shows_negotiated_x25519(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setenv("NO_COLOR", "1")
        out = _render_to_string(_build_result())
        assert "classical_probe" in out
        assert "X25519" in out

    def test_declined_probe_row_shows_not_offered(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setenv("NO_COLOR", "1")
        result = _build_result()
        declined = result.evidence[1].model_copy(
            update={
                "observation_type": ObservationType.NOT_OFFERED,
                "negotiated_group": None,
                "failure_category": None,
                "probe_role": ProbeRole.CLASSICAL_CONTROL,
            }
        )
        out = _render_to_string(
            result.model_copy(update={"evidence": (result.evidence[0], declined)})
        )
        assert "classical_probe" in out
        assert "not offered" in out


class TestNoColorEnvVar:
    """NO_COLOR=any-value disables ANSI escapes."""

    def test_no_color_set_strips_ansi(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("NO_COLOR", "1")
        out = _render_to_string(_build_result())
        assert ANSI_ESCAPE.search(out) is None, (
            "NO_COLOR=1 should disable ANSI color output entirely"
        )

    def test_no_color_empty_string_also_disables_color(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """https://no-color.org: any value, including the empty string, disables color."""
        monkeypatch.setenv("NO_COLOR", "")
        out = _render_to_string(_build_result())
        assert ANSI_ESCAPE.search(out) is None


class TestFindingsTableProtocolColumn:
    """The findings table includes the new Protocol column."""

    def test_protocol_column_header_present(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setenv("NO_COLOR", "1")
        out = _render_to_string(_build_result())
        assert "Protocol" in out

    def test_cwe_is_rendered_for_classified_finding(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setenv("NO_COLOR", "1")
        result = _build_result()
        values = result.findings[0].model_dump()
        values["rule_id"] = "tls.transport.weak"
        finding = Finding.model_validate(values)

        assert "CWE-327" in _render_to_string(result.model_copy(update={"findings": (finding,)}))

    def test_finding_detail_and_cwe_name_are_rendered(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setenv("NO_COLOR", "1")
        values = _build_result().findings[0].model_dump()
        values.update(
            {
                "rule_id": "tls.transport.weak",
                "title": "RC4-SHA is weak",
                "algorithm": "RC4-SHA",
            }
        )
        finding = Finding.model_validate(values)
        out = _render_to_string(_build_result().model_copy(update={"findings": (finding,)}))

        assert "RC4-SHA is weak" in out
        assert "Use of a" in out
        assert "Broken or" in out

    def test_findings_group_by_protocol_and_crypto_without_dropping_rules(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setenv("NO_COLOR", "1")
        result = _build_result()
        findings = tuple(
            finding.model_copy(
                update={
                    "protocol_version": "TLSv1",
                    "algorithm": crypto,
                    "negotiated_group": crypto,
                    "title": title,
                    "rule_id": rule_id,
                }
            )
            for finding, title, rule_id, crypto in (
                (result.findings[0], "Weak RC4-SHA", "tls.transport.weak", "RC4-SHA"),
                (
                    result.findings[1],
                    "Legacy AES256-SHA offered",
                    "tls.legacy.protocol_offered",
                    "AES256-SHA",
                ),
            )
        )

        out = _render_to_string(result.model_copy(update={"findings": findings}))
        findings_text = out.split("Findings", 1)[1].split("Scan details", 1)[0]

        assert findings_text.count("TLSv1") == 2
        assert "RC4-SHA" in findings_text
        assert "AES256-SHA" in findings_text
        assert "tls.transport.weak" in findings_text
        assert "tls.legacy.protocol_offered" in findings_text

    def test_empty_findings_section_is_explicit(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setenv("NO_COLOR", "1")
        result = _build_result().model_copy(
            update={
                "findings": (),
                "summary": _build_result().summary.model_copy(
                    update={"finding_count": 0, "highest_severity": None}
                ),
            }
        )

        out = _render_to_string(result)

        assert "Findings" in out
        assert "No findings" in out

    def test_protocol_value_rendered_per_finding(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setenv("NO_COLOR", "1")
        out = _render_to_string(_build_result())
        # Two findings both have protocol_version=TLSv1.3.
        assert out.count("TLSv1.3") >= 2

    def test_ssh_protocol_and_cwe_are_rendered_as_columns(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setenv("NO_COLOR", "1")
        values = _build_result().findings[0].model_dump()
        values.update(
            {
                "rule_id": "ssh.hostkey.weak",
                "protocol": "ssh",
                "protocol_version": None,
            }
        )
        finding = Finding.model_validate(values)

        out = _render_to_string(_build_result().model_copy(update={"findings": (finding,)}))

        assert "Protocol" in out
        assert "Crypto" in out
        assert "CWE" in out
        assert "SSH" in out
        assert "CWE-327" in out

    def test_finding_id_and_runtime_distinguish_observations(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setenv("NO_COLOR", "1")
        result = _build_result()
        findings = tuple(
            finding.model_copy(update={"runtime": runtime})
            for finding, runtime in zip(
                result.findings,
                ("openssl", "openssl-legacy"),
                strict=True,
            )
        )
        out = _render_to_string(result.model_copy(update={"findings": findings}))
        assert "Finding / Runtime / Rule" in out
        assert "Runtime" in out
        assert "Runtime: openssl" in out
        assert "Runtime: openssl-legacy" in out
        assert "f-hybrid@" not in out
        assert "f-classical@" not in out


class TestExistingContractStillHolds:
    """The pre-existing contract (target locator + schema version visible)
    must still hold after the redesign."""

    def test_target_locator_in_output(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("NO_COLOR", "1")
        out = _render_to_string(_build_result())
        expected_locator = "tls://" + "example.com:443"
        assert expected_locator in out

    def test_rich_summary_uses_compact_posture_projection(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setenv("NO_COLOR", "1")
        result = _build_result()
        interpretation = build_interpretation(result.findings, result.evidence, None)
        result = result.model_copy(
            update={"summary": result.summary.model_copy(update={"interpretation": interpretation})}
        )
        out = _render_to_string(result)
        assert "posture" in out
        assert "PROTECTED" in out
        assert "evidence" not in out
        assert "action" not in out
        assert "overall_status" not in out
        assert "readiness" in out
        assert "hndl_exposure" in out
        assert "downgrade_resistance" in out

    def test_rich_summary_omits_interpretation_axes_when_unavailable(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setenv("NO_COLOR", "1")
        result = _build_result().model_copy(
            update={"summary": _build_result().summary.model_copy(update={"interpretation": None})}
        )

        out = _render_to_string(result)

        assert "readiness" not in out
        assert "downgrade_resistance" not in out

    def test_add_interpretation_rows_is_noop_without_interpretation(self) -> None:
        table = Table()

        _add_interpretation_rows(table, _build_result().summary)

        assert not table.rows

    def test_rich_summary_exposes_canonical_axes(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setenv("NO_COLOR", "1")
        result = _build_result()
        interpretation = build_interpretation(result.findings, result.evidence, None)
        result = result.model_copy(
            update={"summary": result.summary.model_copy(update={"interpretation": interpretation})}
        )

        out = _render_to_string(result)

        for field in (
            "readiness",
            "hndl_exposure",
            "pqc_support",
            "key_exchange",
            "downgrade_resistance",
            "authentication",
            "protocol_hygiene",
        ):
            assert field in out

    def test_ssh_offer_only_does_not_claim_active_pq_protection(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setenv("NO_COLOR", "1")
        result = _build_result()
        evidence = tuple(
            record.model_copy(
                update={"evidence_type": "ssh.kex", "observation_type": ObservationType.OFFERED}
            )
            for record in result.evidence
        )
        findings = tuple(
            finding.model_copy(
                update={
                    "protocol": "ssh",
                    "finding_type": "ssh.kex.hybrid",
                    "rule_id": "ssh.kex.hybrid_offered",
                }
            )
            for finding in result.findings
        )
        interpretation = build_interpretation(findings, evidence, None, protocol="ssh")
        result = result.model_copy(
            update={
                "scan": result.scan.model_copy(update={"scanner_name": "ssh"}),
                "evidence": evidence,
                "findings": findings,
                "summary": result.summary.model_copy(update={"interpretation": interpretation}),
            }
        )

        out = _render_to_string(result)

        assert "active use was not" in out
        assert "confirmed." in out
        assert "Protected by observed post-quantum key exchange" not in out

    def test_ssh_classical_offer_only_does_not_claim_hybrid_offer(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setenv("NO_COLOR", "1")
        result = _build_result()
        evidence = tuple(
            record.model_copy(
                update={
                    "evidence_type": "ssh.kex",
                    "observation_type": ObservationType.OFFERED,
                    "algorithm": "X25519",
                    "negotiated_group": "X25519",
                }
            )
            for record in result.evidence
        )
        findings = tuple(
            finding.model_copy(
                update={
                    "protocol": "ssh",
                    "finding_type": "ssh.kex.classical",
                    "rule_id": "ssh.kex.classical_only",
                    "title": "SSH offers classical key exchange only",
                    "negotiated_group": None,
                }
            )
            for finding in result.findings
        )
        interpretation = build_interpretation(findings, evidence, None, protocol="ssh")
        result = result.model_copy(
            update={
                "scan": result.scan.model_copy(update={"scanner_name": "ssh"}),
                "evidence": evidence,
                "findings": findings,
                "summary": result.summary.model_copy(update={"interpretation": interpretation}),
            }
        )

        out = _render_to_string(result)

        assert "SSH KEX algorithms were offered" in out
        assert "hybrid post-quantum KEX was offered" not in out

    def test_mixed_posture_uses_two_axis_headline(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setenv("NO_COLOR", "1")
        result = _build_result()
        legacy = result.findings[1].model_copy(
            update={
                "finding_type": "tls.legacy.protocol_offered",
                "rule_id": "tls.legacy.protocol_offered",
                "protocol_version": "TLSv1.1",
            },
        )
        result = result.model_copy(
            update={
                "findings": (result.findings[0], legacy),
                "summary": result.summary.model_copy(
                    update={
                        "finding_count": 2,
                        "readiness": Readiness.CLASSICALLY_WEAK,
                    },
                ),
            },
        )
        out = _render_to_string(result)
        assert "PQ posture:" in out
        assert "ACCEPTABLE" in out
        assert "Protocol hygiene:" in out
        assert "ACTION NEEDED" in out
        assert "FAIL — weak legacy fallback" not in out

    def test_ssh_hybrid_recommendation_uses_ssh_wording(self) -> None:
        result = _build_result()
        result = result.model_copy(
            update={"scan": result.scan.model_copy(update={"scanner_name": "ssh"})}
        )
        recommendation = _classically_weak_with_pqc_recommendation(result, "sntrup761x25519")
        assert recommendation == (
            "PQ hybrid sntrup761x25519 works. "
            "Classical SSH algorithms remain offered; review fallback posture."
        )

    def test_rule_id_is_not_ellipsized(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setenv("NO_COLOR", "1")
        out = _render_to_string(_build_result())
        assert "tls.hybrid.negotiated_pq" in out

    def test_findings_are_sorted_by_severity(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setenv("NO_COLOR", "1")
        result = _build_result()
        out = _render_to_string(result)
        assert out.index("tls.classical.negotiated_x25519") < out.index(
            "tls.hybrid.negotiated_pq",
        )

    def test_schema_version_in_output(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setenv("NO_COLOR", "1")
        out = _render_to_string(_build_result())
        assert "qureddy.scan.v1" in out

    def test_header_in_output(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """The canonical HEADER constant appears in output.

        Pins via the imported `HEADER` (not a hardcoded literal) so a
        version bump propagates without test churn. Pre-extraction
        hardcoding `\"QuReddy 0.1.0 by BreachSAFE\"` was the
        version-drift bug the branding extraction fixed.
        """
        monkeypatch.setenv("NO_COLOR", "1")
        out = _render_to_string(_build_result())
        assert HEADER in out

    def test_footer_contains_identity_and_run_provenance(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setenv("NO_COLOR", "1")
        out = _render_to_string(_build_result())
        assert "Run details" in out
        assert "scan_id" in out
        assert "scanner" in out
        assert "tls" in out
        assert "0.0s" in out


class TestFailureCategoryRow:
    """When summary.failure_category is set, it appears in red."""

    def test_failure_category_row_present_when_set(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setenv("NO_COLOR", "1")
        result = _build_result(failure_category=FailureCategory.TLS_HANDSHAKE_FAILED)
        out = _render_to_string(result)
        assert "failure_category" in out
        assert "tls_handshake_failed" in out


class TestDependenciesTable:
    """Capability column shows yes/no, not booleans."""

    def test_supported_capability_renders_yes(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setenv("NO_COLOR", "1")
        out = _render_to_string(_build_result())
        # The capability column header is X25519MLKEM768; the cell value is yes.
        # Verify the cell rendered as "yes" (color stripped under NO_COLOR).
        assert " yes " in out or out.endswith("yes\n") or "│ yes " in out

    def test_missing_legacy_runtime_renders_incomplete_coverage(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("NO_COLOR", "1")
        result = _build_result()
        result = result.model_copy(
            update={
                "dependencies": (
                    *result.dependencies,
                    OpenSSLDependency(
                        name="openssl-legacy",
                        failure_category=FailureCategory.LOCAL_OPENSSL_MISSING,
                    ),
                )
            }
        )

        assert "legacy_coverage" in _render_to_string(result)

    def test_capability_column_has_explicit_label(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setenv("NO_COLOR", "1")
        out = _render_to_string(_build_result())
        assert "openssl_hybrid_support" in out
