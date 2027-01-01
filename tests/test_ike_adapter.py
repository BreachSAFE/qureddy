# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Hermetic integration tests for the stock ike-scan adapter boundary."""

from __future__ import annotations

import hashlib
import os
import stat
import sys
from pathlib import Path

import pytest

from qureddy.core.contracts import CollectionFailureKind, ScanSource, SourceKind
from qureddy.core.models import FailureCategory, ObservationType, ProbeCommand, ProbeResult
from qureddy.scanners.ike.adapter import (
    IkeScanAdapter,
    _output_failure_category,
    _process_failure,
    _process_response,
    _redacted_output,
)
from qureddy.scanners.ike.evidence import response_evidence
from qureddy.scanners.ike.execution import ProcessOutput
from qureddy.scanners.ike.parser import ParsedIKEResponse
from qureddy.scanners.ike.psk import is_pskcrack_artifact, temporary_pskcrack_path
from qureddy.scanners.ike.types import IKEMode, IKEParseStatus

_FIXTURES = Path(__file__).parent / "fixtures" / "ike-discovery"
_PSKCRACK_LINE = ":".join(f"{value:02x}" for value in range(1, 10))


def _tool(tmp_path: Path, body: str) -> str:
    """Create a real executable child process for an adapter integration test."""
    script = tmp_path / "ike_scan_fixture.py"
    script.write_text(f"import sys\n{body}\n")
    if os.name == "nt":
        path = tmp_path / "ike-scan-fixture.cmd"
        path.write_text(f'@"{sys.executable}" "{script}" %*\n')
        return str(path)
    path = tmp_path / "ike-scan-fixture"
    path.write_text(f"#!{sys.executable}\n{script.read_text()}")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return str(path)


def _source(*, mode: str = "ikev2", locator: str = "ike://127.0.0.1:500") -> ScanSource:
    return ScanSource(
        kind=SourceKind.ENDPOINT,
        protocol="ike",
        locator=locator,
        metadata={"mode": mode, "asset_id": "asset-1", "nat_t": "false"},
    )


def _probe(category: FailureCategory | None = None) -> ProbeResult:
    return ProbeResult(
        command=ProbeCommand(executable="ike-scan", args=(), timeout_seconds=1),
        return_code=0,
        stdout_sha256="0" * 64,
        stderr_sha256="0" * 64,
        parser_input="",
        duration_ms=1,
        failure_category=category,
    )


def test_adapter_runs_real_executable_and_normalizes_response(tmp_path: Path) -> None:
    binary = _tool(
        tmp_path,
        """if "--version" in sys.argv:
    print("ike-scan 9.9")
    raise SystemExit
print("Handshake returned (1 transforms) Encr=AES KeyLength=256 Prf=SHA2 Integ=HMAC_SHA2 Group=14:modp2048")""",
    )
    adapter = IkeScanAdapter(binary)

    result = adapter.run(_source(), timeout_seconds=1)

    assert adapter.available()
    assert adapter.version == "9.9"
    assert adapter.dependency().failure_category is None
    assert result.failure is None
    assert all(
        row.observation_type is ObservationType.OFFERED
        for row in result.evidence
        if not row.evidence_type.startswith("ike.mode.")
    )
    assert {record.evidence_type for record in result.evidence} == {
        "ike.mode.responded",
        "ike.cipher",
        "ike.prf",
        "ike.integrity",
        "ike.dh_group",
    }


def test_aggressive_probe_detects_psk_exposure_without_serializing_material(
    tmp_path: Path,
) -> None:
    """Keep HASH_R private while emitting one canonical exposure observation (#763)."""
    binary = _tool(
        tmp_path,
        f'''if "--version" in sys.argv:
    print("ike-scan 9.9")
    raise SystemExit
destination = next(arg.split("=", 1)[1] for arg in sys.argv if arg.startswith("--pskcrack="))
with open(destination, "w", encoding="ascii") as artifact:
    artifact.write("{_PSKCRACK_LINE}\\n")
print("Aggressive Mode Handshake returned KeyExchange(x) Nonce(x) ID(Type=x)")''',
    )

    result = IkeScanAdapter(binary).run(_source(mode="ikev1_aggressive"), timeout_seconds=1)

    by_type = {record.evidence_type: record for record in result.evidence}
    exposed = by_type["ike.psk_hash_exposed"]
    assert exposed.protocol_version == "IKEv1"
    assert exposed.probe_result is None
    mode = by_type["ike.mode.responded"]
    assert mode.probe_result is not None
    assert mode.probe_result.command.redacted
    assert "--pskcrack=<private-temp>" in mode.probe_result.command.args
    serialized = " ".join(mode.probe_result.command.args)
    assert _PSKCRACK_LINE not in serialized
    assert str(tmp_path) not in serialized


@pytest.mark.parametrize(
    "content",
    [
        "",
        "01:02:03:04:05:06:07:08",
        "01:02:03:04:05:06:07:08:xyz",
        "01:02:03:04:05:06:07:08:9",
        "01:02:03:04:05:06:07:08:09\n01:02:03:04:05:06:07:08:09",
    ],
)
def test_pskcrack_artifact_rejects_incomplete_or_malformed_content(
    tmp_path: Path, content: str
) -> None:
    path = tmp_path / "ike.psk"
    path.write_text(content, encoding="ascii")

    assert not is_pskcrack_artifact(path)


def test_pskcrack_destination_is_private_and_run_scoped() -> None:
    with temporary_pskcrack_path(enabled=True) as path:
        assert path is not None
        if os.name != "nt":
            assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
            assert stat.S_IMODE(path.stat().st_mode) == 0o600
        retained = path

    assert not retained.exists()
    assert not retained.parent.exists()


def test_disabled_or_oversized_pskcrack_artifact_is_rejected(tmp_path: Path) -> None:
    with temporary_pskcrack_path(enabled=False) as path:
        assert path is None

    missing = tmp_path / "missing.psk"
    oversized = tmp_path / "oversized.psk"
    oversized.write_bytes(b"00" * (64 * 1024))
    assert not is_pskcrack_artifact(missing)
    assert not is_pskcrack_artifact(oversized)


def test_pskcrack_artifact_rejects_read_errors(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A disappearing or unreadable private artifact is not an exposure claim."""
    path = tmp_path / "ike.psk"
    path.write_bytes(b"00")

    def raise_read_error(*args: object, **kwargs: object) -> object:
        raise OSError("simulated read failure")

    monkeypatch.setattr(Path, "open", raise_read_error)
    assert not is_pskcrack_artifact(path)


def test_adapter_marks_zero_responder_identity_not_testable(tmp_path: Path) -> None:
    """Do not project a reflected initiator packet as responder findings (#766)."""
    reflected = (_FIXTURES / "ike_scan_1_9_5_loopback_ikev2.txt").read_text()
    binary = _tool(
        tmp_path,
        f"""if \"--version\" in sys.argv:
    print(\"ike-scan 1.9.5\")
    raise SystemExit
print({reflected!r})""",
    )

    result = IkeScanAdapter(binary).run(_source(), timeout_seconds=1)

    assert result.failure is None
    assert len(result.evidence) == 1
    assert result.evidence[0].evidence_type == "ike.mode.unbound"
    assert result.evidence[0].observation_type is ObservationType.NOT_TESTABLE
    assert result.evidence[0].failure_category is FailureCategory.IKE_OUTPUT_MALFORMED


@pytest.mark.parametrize(
    ("port", "retry", "limit", "message"),
    [
        (65536, 1, 64, "source_port"),
        (0, 0, 64, "retry"),
        (0, 1, 0, "output_limit"),
    ],
)
def test_adapter_rejects_invalid_limits(port: int, retry: int, limit: int, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        IkeScanAdapter(source_port=port, retry=retry, output_limit=limit)


def test_missing_adapter_reports_dependency_and_typed_failures() -> None:
    adapter = IkeScanAdapter("qureddy-definitely-missing-ike-scan")
    wrong = ScanSource(kind=SourceKind.STATIC_INVENTORY, locator="x", protocol="ike")

    assert not adapter.available()
    assert adapter.version == "unknown"
    assert adapter.dependency().failure_category is FailureCategory.LOCAL_IKE_SCAN_MISSING
    unsupported = adapter.run(wrong, timeout_seconds=1).failure
    unavailable = adapter.run(_source(), timeout_seconds=1).failure
    assert unsupported is not None
    assert unsupported.kind is CollectionFailureKind.UNSUPPORTED
    assert unavailable is not None
    assert unavailable.kind is CollectionFailureKind.UNAVAILABLE
    with pytest.raises(FileNotFoundError):
        adapter._require_binary()  # noqa: SLF001


@pytest.mark.parametrize(
    "source",
    [
        ScanSource(kind=SourceKind.ENDPOINT, protocol="ike", locator="ike://host:500"),
        _source(locator="ike:missing-authority"),
    ],
)
def test_adapter_rejects_malformed_sources(tmp_path: Path, source: ScanSource) -> None:
    adapter = IkeScanAdapter(_tool(tmp_path, "raise SystemExit(0)"))
    result = adapter.run(source, timeout_seconds=1)
    assert result.failure is not None
    assert result.failure.kind is CollectionFailureKind.MALFORMED


def test_adapter_maps_exec_format_error(tmp_path: Path) -> None:
    suffix = ".exe" if os.name == "nt" else ""
    binary = tmp_path / f"bad-executable{suffix}"
    binary.write_text("not an executable format")
    binary.chmod(binary.stat().st_mode | stat.S_IXUSR)
    result = IkeScanAdapter(str(binary)).run(_source(), timeout_seconds=1)
    assert result.failure is not None
    assert result.failure.kind is CollectionFailureKind.EXECUTION


def test_version_falls_back_for_empty_nonzero_and_unexecutable_tools(tmp_path: Path) -> None:
    empty = IkeScanAdapter(_tool(tmp_path, "raise SystemExit(0)"))
    assert empty.version == "unknown"
    assert IkeScanAdapter(_tool(tmp_path, "raise SystemExit(2)")).version == "unknown"
    assert empty.dependency().failure_category is FailureCategory.LOCAL_IKE_SCAN_BROKEN


@pytest.mark.parametrize(
    ("stderr", "expected"),
    [
        (
            b'WARNING: gethostbyname failed for "vpn.example" - target ignored\n'
            b"ERROR: No hosts to process.\n",
            FailureCategory.TARGET_CONNECT_FAILED,
        ),
        (
            b"ERROR: Could not bind network socket to local port 40000\n"
            b"ERROR: bind: Address already in use\n",
            FailureCategory.LOCAL_IKE_SCAN_MISSING,
        ),
    ],
)
def test_nonzero_ike_scan_diagnostics_keep_target_and_local_failures_distinct(
    stderr: bytes, expected: FailureCategory
) -> None:
    output = ProcessOutput(return_code=1, stdout=b"", stderr=stderr, duration_ms=1)

    assert _output_failure_category(output, binary_usable=True) is expected


def test_process_state_helpers_cover_each_typed_outcome() -> None:
    outputs = [
        ProcessOutput(-9, b"", b"", 1, timed_out=True),
        ProcessOutput(-9, b"", b"", 1, output_limited=True),
        ProcessOutput(2, b"", b"", 1),
        ProcessOutput(0, b"Handshake returned", b"", 1),
    ]
    assert [_output_failure_category(item) for item in outputs] == [
        FailureCategory.IKE_PROBE_TIMEOUT,
        FailureCategory.IKE_OUTPUT_LIMIT,
        FailureCategory.TARGET_SCAN_FAILED,
        None,
    ]
    failures = [_process_failure(item) for item in outputs]
    assert [failure.kind if failure else None for failure in failures] == [
        CollectionFailureKind.TIMEOUT,
        CollectionFailureKind.MALFORMED,
        CollectionFailureKind.EXECUTION,
        None,
    ]
    assert (
        _process_response(IKEMode.IKEV2, output=outputs[0], text="").status
        is IKEParseStatus.NO_RESPONSE
    )
    assert (
        _process_response(IKEMode.IKEV2, output=outputs[-1], text="Handshake returned").status
        is IKEParseStatus.RESPONDED
    )


def test_response_evidence_covers_rejection_silence_and_identity() -> None:
    rejected = ParsedIKEResponse(
        mode=IKEMode.IKEV2,
        status=IKEParseStatus.REJECTED,
        responder_notify="NO_PROPOSAL_CHOSEN",
    )
    rejected_records = response_evidence(
        rejected, asset_id="asset-1", source="fixture", probe_result=_probe(), nat_t=True
    )
    assert all(row.protocol_version is None for row in rejected_records)
    assert [record.evidence_type for record in rejected_records] == [
        "ike.mode.rejected",
        "ike.notify",
    ]
    silent = ParsedIKEResponse(mode=IKEMode.IKEV1_MAIN, status=IKEParseStatus.NO_RESPONSE)
    silent_records = response_evidence(
        silent,
        asset_id="asset-1",
        source="fixture",
        probe_result=_probe(),
        nat_t=False,
        psk_hash_exposed=True,
    )
    assert silent_records[0].observation_type is ObservationType.NO_RESPONSE
    assert len(silent_records) == 1
    identity = ParsedIKEResponse(
        mode=IKEMode.IKEV1_AGGRESSIVE,
        status=IKEParseStatus.RESPONDED,
        identity_exposed=True,
    )
    records = response_evidence(
        identity, asset_id="asset-1", source="fixture", probe_result=_probe(), nat_t=False
    )
    assert records[-1].evidence_type == "ike.identity_exposed"


@pytest.mark.parametrize("exit_code", [0, 1])
def test_vendor_id_redaction_precedes_diagnostics_and_digests(
    tmp_path: Path, exit_code: int
) -> None:
    """A change confined to Vendor ID bodies must be invisible even on a tool failure."""
    probes = []
    for body in (b"private-a", b"private-b"):
        marker = body.hex()
        binary = _tool(
            tmp_path,
            f"""if "--version" in sys.argv:
    print("ike-scan 1.9.5")
    raise SystemExit
print("IKEv2 SA_INIT Handshake returned (1 transforms) Encr=AES")
print("VID={marker} (Private label)")
print("vid = {marker}z", file=sys.stderr)
raise SystemExit({exit_code})""",
        )
        result = IkeScanAdapter(binary).run(_source(), timeout_seconds=1)
        mode = next(row for row in result.evidence if row.evidence_type.startswith("ike.mode."))
        probe = mode.probe_result
        assert probe is not None
        retained = probe.parser_input + "".join(row.model_dump_json() for row in result.evidence)
        assert marker not in retained
        assert "Private label" not in retained
        assert mode.ike_vendor_id_lengths == (() if exit_code else (len(body),))
        assert probe.stdout_sha256 == hashlib.sha256(probe.parser_input.encode()).hexdigest()
        assert probe.stderr_sha256 == hashlib.sha256(probe.stderr_excerpt.encode()).hexdigest()
        probes.append((probe.stdout_sha256, probe.stderr_sha256))
    assert probes[0] == probes[1]


@pytest.mark.parametrize("limited", [True, False])
def test_redaction_preserves_non_vendor_bytes_across_the_excerpt_boundary(limited: bool) -> None:
    """Cutting the stream at byte 4096 before redaction would expose part of the body."""
    prefix = b"\xff" + b" " * 4087
    stderr = b"\xfegethostbyname failed\r\n"
    stdout = prefix + b"VID=707269766163792d32313237"
    raw = ProcessOutput(1, stdout, stderr, 1, output_limited=limited)
    safe = _redacted_output(raw)
    assert safe.stdout == prefix + b"VID=[redacted]"
    assert safe.stderr == stderr
    assert safe.output_limited is limited
