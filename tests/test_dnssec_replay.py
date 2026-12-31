# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Saved signature times → capture-relative state → consistent ScanResult replay (#1730)."""

from __future__ import annotations

import json
from base64 import b64encode
from datetime import UTC, datetime
from typing import TYPE_CHECKING

import pytest
from pydantic import ValidationError

from qureddy.core.coverage import CoverageState
from qureddy.core.dns import DNSObservation, DNSRecord
from qureddy.core.dns_assets import signing_method
from qureddy.core.dns_inventory import DelegationDetail
from qureddy.core.email import EmailReceipt
from qureddy.core.errors import TargetParseError
from qureddy.core.models import ScanResult
from qureddy.output.cbom import build_cbom_payload
from qureddy.scanners.dns.report import import_dns

if TYPE_CHECKING:
    from pathlib import Path

_WRAP = 2**32
_CAPTURE = "2026-12-24T12:00:00Z"
_SIGNATURE = b64encode(bytes(64)).decode()
_WINDOW = "20261231000000 20261201000000"


def _row(observed: str, window: str) -> dict[str, object]:
    """Use inert bytes. A signature time window says nothing about verification."""
    return {
        "name": "qureddy.test",
        "rrtype": "RRSIG",
        "source": "fixture",
        "observed_at": observed,
        "values": [f"MX 15 2 300 {window} 12345 private.qureddy.test. {_SIGNATURE}"],
    }


def _snapshot(tmp_path: Path, window: str = _WINDOW) -> Path:
    path = tmp_path / "capture.json"
    data = {"domain": "qureddy.test", "dns": [_row(_CAPTURE, window)]}
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


@pytest.mark.parametrize("field", ["time_state", "observed_at"])
def test_replay_rejects_inconsistent_capture(tmp_path: Path, field: str) -> None:
    report = import_dns(_snapshot(tmp_path)).model_dump(mode="json")
    capture = report["evidence"][0]["dns"]
    assert capture["details"][0]["time_state"] == "within_window"
    if field == "observed_at":
        capture[field] = "2027-01-01T00:00:00Z"
    else:
        capture["details"][0][field] = "expired"
    with pytest.raises(ValidationError, match="RRSIG"):
        ScanResult.model_validate(report)
    with pytest.raises(ValidationError, match="RRSIG"):
        DNSObservation.model_validate(capture)


@pytest.mark.parametrize(
    ("seconds", "window", "expected"),
    [
        (-11, "10 4294967286", "before_inception"),
        (-10, "10 4294967286", "within_window"),
        (10, "10 4294967286", "within_window"),
        (11, "10 4294967286", "expired"),
        (0, "2147483648 0", "indeterminate"),
        (0, "2147483649 2147483648", "indeterminate"),
    ],
)
def test_capture_clock_wrap_and_half_cycle(seconds: int, window: str, expected: str) -> None:
    """RFC 4034 §3.1.5 and RFC 1982 §3.2 use 32-bit time, including at replay."""
    observed = datetime.fromtimestamp(_WRAP + seconds, UTC).isoformat()
    row = DNSRecord.model_validate(_row(observed, window))
    observation = row.observation()
    (detail,) = observation.details
    assert detail.rrtype == "RRSIG"
    assert detail.time_state == expected
    if seconds:
        assert detail.inception == datetime.fromtimestamp(_WRAP - 10, UTC)
        assert detail.expiration == datetime.fromtimestamp(_WRAP + 10, UTC)
    assert DNSObservation.model_validate_json(observation.model_dump_json()) == observation


def test_saved_signature_is_inventory_only(tmp_path: Path) -> None:
    path = _snapshot(tmp_path)
    result = import_dns(path)
    payload = result.model_dump_json()
    assert ScanResult.model_validate_json(payload) == result
    assert _SIGNATURE not in payload
    assert "private" not in payload
    (component,) = build_cbom_payload(result)["components"]
    props = {item["name"]: item["value"] for item in component["properties"]}
    assert props["qureddy:signature.authentication"] == "Ed25519"
    assert result.scan.total_attempts == 0
    assert result.summary.quscore is not None
    assert result.summary.quscore.scope == "dns"
    assert result.summary.quscore.score is None
    assert result.summary.quscore.rating is None
    assert result.coverage[1].collector == "DNSSEC"
    assert result.coverage[1].state == CoverageState.NOT_RUN
    with pytest.raises(ValidationError, match="unsupported email policy record type"):
        EmailReceipt.model_validate_json(path.read_bytes())


def test_delegation_digest_and_signing_method_keep_distinct_namespaces() -> None:
    fields = {"algorithm": 15, "algorithm_name": "ED25519", "key_tag": 12345, "digest": "ab" * 32}
    assert DelegationDetail.model_validate(fields | {"digest_type": 2}).hash_algorithm == "SHA-256"
    assert DelegationDetail.model_validate(fields | {"digest_type": 3}).hash_algorithm is None
    with pytest.raises(ValidationError, match="digest length"):
        DelegationDetail.model_validate(fields | {"digest_type": 1})
    assert signing_method(255) == "DNSSEC-255"


def test_invalid_saved_signature_never_exposes_record_data(tmp_path: Path) -> None:
    path = _snapshot(tmp_path, "invalid")
    with pytest.raises(TargetParseError, match="RRSIG") as caught:
        import_dns(path)
    assert "private" not in str(caught.value)
    assert _SIGNATURE not in str(caught.value)
