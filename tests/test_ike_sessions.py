# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Replay sanitized strongSwan client sessions. Never start a discovery subprocess."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from qureddy.cli import app

_DATA = Path(__file__).parent / "fixtures" / "ike-discovery"
_TARGET = "192.0.2.20"
_LOGS = tuple(_DATA / f"strongswan-{mode}.txt" for mode in ("main", "aggressive", "v2"))


def _args(*files: Path) -> list[str]:
    return [
        "scan",
        "ike",
        _TARGET,
        "--format",
        "json",
        "--quiet",
        *(part for path in files for part in ("--strongswan-log", str(path))),
    ]


def test_swan_sessions_retain_modes_and_separate_esp(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PATH", "")
    result = CliRunner().invoke(app, _args(*_LOGS))
    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    assert data["scan"]["total_attempts"] == 3
    assert data["dependencies"] == []
    assert {"ike.v1.present", "ike.v2.session"} <= {item["rule_id"] for item in data["findings"]}
    assert data["summary"]["quscore"]["score"] == 300
    rows = [item for item in data["evidence"] if item.get("ike_session")]
    assert [r["ike_exchange_mode"] for r in rows] == ["ikev1_main", "ikev1_aggressive", "ikev2"]
    assert [r["transport"] for r in rows] == ["udp", "nat_t", "nat_t"]
    for row in rows:
        assert row["ike_session"]["esp_proposal"] == "AES_GCM_16_256/NO_EXT_SEQ"
        assert row["probe_state"] == "negotiated"
        assert row["probe_result"] is None
    assert rows[2]["ike_session"]["ike_proposal"] == "AES_GCM_16_256/PRF_HMAC_SHA2_384/ECP_384"
    assert {
        e["ike_group_id"] for e in data["evidence"] if e["evidence_type"] == "ike.dh_group"
    } == {14, 20}
    assert all(
        s not in result.stdout
        for s in ("client.invalid", "responder.invalid", "00000001_i", str(_DATA), "192.0.2.10")
    )
    assert "before authentication" not in result.stdout


def test_swan_v2_alone_has_no_ikev1_grade() -> None:
    result = CliRunner().invoke(app, _args(_LOGS[2]))
    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    assert data["summary"].get("quscore") is None
    assert "ike.v2.session" in {item["rule_id"] for item in data["findings"]}
    assert "ike-scan" not in result.stdout


@pytest.mark.parametrize(
    ("original", "replacement"),
    [
        ("to 192.0.2.20", "to 192.0.2.21"),
        ("...192.0.2.20[", "...192.0.2.21["),
        ("parsed ID_PROT", "parsed AGGRESSIVE"),
        ("with RSA_EMSA_PKCS1_NULL successful", "failed"),
        ("main[10] established", "other[10] established"),
        ("[IKE] CHILD_SA", "[IKE] incomplete"),
        ("initiate completed successfully", "initiate failed"),
        ("PRF_HMAC_SHA2_256", "MALFORMED"),
        ("ESP:AES_GCM_16_256", "ESP:/"),
        ("[500]", "[4500]"),
        ("[IKE] CHILD_SA", "[IKE] authentication failed\n[IKE] CHILD_SA"),
    ],
)
def test_unrelated_or_incomplete_log_is_a_usage_error(
    tmp_path: Path, original: str, replacement: str
) -> None:
    source = _LOGS[0].read_text()
    assert original in source
    bad = tmp_path / "bad.txt"
    bad.write_text(source.replace(original, replacement))
    result = CliRunner().invoke(app, _args(_LOGS[2], bad))
    assert result.exit_code == 4, result.output
    assert result.stdout == ""
    assert "client.invalid" not in result.stderr


def test_reject_duplicate_and_mixed_sources() -> None:
    for args in (_args(_LOGS[0], _LOGS[0]), [*_args(_LOGS[0]), "--nat-t"]):
        result = CliRunner().invoke(app, args)
        assert result.exit_code == 4
        assert "strongswan-log" in result.stderr


def test_session_exports_bind_one_ike_and_esp_selection_to_each_attempt(tmp_path: Path) -> None:
    args = _args(*_LOGS)
    result = CliRunner().invoke(app, [*args, "--format", "nuclei", "--output-dir", str(tmp_path)])
    assert result.exit_code == 0, result.output
    cbom = json.loads((tmp_path / "scan.cdx.json").read_bytes())
    props = {p["name"]: p["value"] for p in cbom["metadata"]["properties"]}
    prefix = "qureddy:ike.ikev2.nat_t.3."
    assert props[prefix + "esp_proposal"] == "AES_GCM_16_256/NO_EXT_SEQ"
    assert props[prefix + "peer_authentication"] == "RSA_EMSA_PKCS1_SHA2_256"
    assert prefix + "return_code" not in props
    rows = json.loads((tmp_path / "scan.jsonl").read_text().splitlines()[-1])["ike_probes"]
    sessions = [r["ike_session"] for r in rows if "ike_session" in r]
    assert len(sessions) == 3
    assert sessions[-1]["log_sha256"] == props[prefix + "log_sha256"]
    for path in tmp_path.glob("scan.*"):
        assert b"client.invalid" not in path.read_bytes()
        assert b"responder.invalid" not in path.read_bytes()


def test_swan_v2_psk_on_custom_port_requires_authenticated_peer(tmp_path: Path) -> None:
    """The local PSK line reports intent. The remote success and both SAs prove completion."""
    log = _DATA / "strongswan-v2-psk.txt"
    args = _args(log)
    assert CliRunner().invoke(app, args).exit_code == 4
    args[2] = f"{_TARGET}:1501"
    result = CliRunner().invoke(app, args)
    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    (record,) = [r for r in data["evidence"] if r.get("ike_session")]
    assert record["ike_exchange_mode"] == "ikev2"
    assert record["ike_session"]["peer_authentication"] == "PSK"
    assert record["ike_session"]["esp_proposal"] == "AES_GCM_16_256/NO_EXT_SEQ"
    assert "client.invalid" not in result.stdout
    assert "gateway.invalid" not in result.stdout
    incomplete = tmp_path / "incomplete.txt"
    incomplete.write_text(log.read_text().replace("pre-shared key successful", "pre-shared key"))
    args[-1] = str(incomplete)
    rejected = CliRunner().invoke(app, args)
    assert rejected.exit_code == 4
    assert rejected.stdout == ""


@pytest.mark.parametrize(
    ("preamble", "exit_code"),
    [('[IKE] sending cert request for "CN=Lab CA"', 0), ("[IKE] unrelated session", 4)],
)
def test_swan_aggressive_only_allows_certificate_request_preamble(
    tmp_path: Path, preamble: str, exit_code: int
) -> None:
    log = tmp_path / "aggressive.txt"
    log.write_text(preamble + "\n" + _LOGS[1].read_text())
    result = CliRunner().invoke(app, _args(log))
    assert result.exit_code == exit_code
    assert "Lab CA" not in result.output
