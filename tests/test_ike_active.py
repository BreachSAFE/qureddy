# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Endpoint scans distinguish the local IPsec state from the discovery reply."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from qureddy.cli import app
from qureddy.core.targets import parse_ike_target
from qureddy.scanners.ike import active as client
from tests.test_ike_scanner import _tool

_SAS = """list-sa event {
  private-connection {
    version = 2
    state = ESTABLISHED
    local-host = 192.0.2.10
    remote-host = 192.0.2.20
    remote-port = 1501
    remote-id = private-peer.invalid
    initiator = yes
    responder-spi = 0102030405060708
    encr-alg = AES_GCM_16
    encr-keysize = 256
    prf-alg = PRF_HMAC_SHA2_384
    dh-group = ECP_384
    child-sas {
      private-child {
        state = INSTALLED
        protocol = ESP
        encr-alg = AES_GCM_16
        encr-keysize = 256
        packets-in = 2
        packets-out = 3
        local-ts = [
          10.0.0.0/8
        ]
      }
    }
  }
}
list-sas reply {
}
"""
_TARGET = "192.0.2.20:1501"


def _tools(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, snapshot: str = _SAS) -> None:
    """Install stand-ins for both executables, with one unambiguous rejection per probe."""
    binary = _tool(tmp_path, "vpn\tNotify message 14 (NO-PROPOSAL-CHOSEN)")
    Path(binary).rename(tmp_path / ("ike-scan.cmd" if os.name == "nt" else "ike-scan"))
    entry = tmp_path / "swanctl"
    entry.write_text(
        f"#!{sys.executable}\nimport sys\n"
        "assert sys.argv[1:] == ['--list-sas', '--noblock', '--pretty', '--uri', 'unix:///var/run/charon.vici']\n"
        f"print({snapshot!r}, end='')\n"
    )
    entry.chmod(0o700)
    if os.name == "nt":
        (tmp_path / "swanctl.cmd").write_text(f'@"{sys.executable}" "{entry}" %*\n')
    monkeypatch.setenv("PATH", str(tmp_path))


def test_endpoint_preserves_rejections_and_collects_active_session(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _tools(tmp_path, monkeypatch)
    result = CliRunner().invoke(app, ["scan", "ike", _TARGET, "--format", "json", "--quiet"])
    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    assert data["scan"]["status"] == "rejected"
    assert data["scan"]["total_attempts"] == 3
    assert sum(r["evidence_type"] == "ike.notify" for r in data["evidence"]) == 3
    assert {"ike.v2.session", "ike.proposal.rejected", "ike.kex.classical"} <= {
        f["rule_id"] for f in data["findings"]
    }
    (active,) = [r for r in data["evidence"] if r.get("ike_installed")]
    assert active["protocol_version"] == "IKEv2"
    assert active["ike_installed"]["packets_out"] == 3
    assert active["ike_installed"]["esp_proposal"] == "AES_GCM_16_256"
    assert "private-peer" not in result.stdout
    assert "private-connection" not in result.stdout
    assert "0102030405060708" not in result.stdout
    assert "10.0.0.0" not in result.stdout


def test_only_an_installed_child_of_the_requested_peer_counts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Read one daemon listing containing unrelated sessions and an in-progress child."""
    event, reply = _SAS.split("list-sas reply")
    snapshot = (
        event.replace("192.0.2.20", "192.0.2.21")
        + event.replace("1501", "500")
        + event.replace("INSTALLED", "REKEYING")
        + event.replace("initiator = yes", "initiator = no")
        + _SAS
    )
    monkeypatch.setattr(client.shutil, "which", lambda _: "/fixture/swanctl")
    monkeypatch.setattr(client, "_read_client", lambda *_: snapshot)
    target = parse_ike_target(_TARGET)
    assert (
        sum(bool(row.ike_installed) for row in client.local_session_evidence(target, "asset", 2))
        == 1
    )
    snapshot = snapshot.removesuffix(reply)
    assert client.local_session_evidence(target, "asset", 2) == []


def test_hostname_must_resolve_to_one_distinct_peer(monkeypatch: pytest.MonkeyPatch) -> None:
    target = parse_ike_target("vpn.example.org:1501")
    monkeypatch.setattr(client.shutil, "which", lambda _: "/fixture/swanctl")
    monkeypatch.setattr(client, "_read_client", lambda *_: _SAS)
    addresses = [(0, 0, 0, "", ("192.0.2.20", 0))] * 2
    monkeypatch.setattr(client.socket, "getaddrinfo", lambda *a, **kw: addresses)
    assert client.local_session_evidence(target, "asset", 2)[0].ike_installed
    addresses.append((0, 0, 0, "", ("192.0.2.21", 0)))
    assert client.local_session_evidence(target, "asset", 2) == []


def test_discovery_only_skips_the_daemon(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _tools(tmp_path, monkeypatch)
    monkeypatch.setattr(client, "_read_client", lambda *_: pytest.fail("unexpected lookup"))
    args = ["scan", "ike", _TARGET, "--quiet", "--format", "json", "--no-local-sessions"]
    result = CliRunner().invoke(app, args)
    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    assert data["scan"]["status"] == "rejected"
    assert all(not row.get("ike_installed") for row in data["evidence"])


def test_bundle_separates_installed_v1_from_discovery(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    snapshot = (
        _SAS.replace("version = 2", "version = 1")
        .replace("packets-in = 2", "packets-in = 0")
        .replace("packets-out = 3", "")
    )
    _tools(tmp_path, monkeypatch, snapshot)
    report = tmp_path / "bundle"
    result = CliRunner().invoke(
        app, ["scan", "ike", _TARGET, "--format", "nuclei", "--output-dir", str(report), "--quiet"]
    )
    assert result.exit_code == 0, result.output
    data = json.loads((report / "scan.json").read_text())
    (row,) = [e for e in data["evidence"] if e.get("ike_installed")]
    assert row["protocol_version"] == "IKEv1"
    assert not row.get("ike_exchange_mode")
    assert "peer_authentication" not in row["ike_installed"]
    assert data["summary"]["quscore"]["score"] == 300
    lines = (report / "scan.jsonl").read_text().splitlines()
    (summary,) = [record for line in lines if "ike_installed" in (record := json.loads(line))]
    assert summary["ike_installed"][0]["evidence_id"] == row["id"]
    assert all(p["evidence_id"] != row["id"] for p in summary["ike_probes"])
    props = json.loads((report / "scan.cdx.json").read_text())["metadata"]["properties"]
    fields = {p["name"].split(".")[-1]: p["value"] for p in props if ".installed-1." in p["name"]}
    assert fields["packets_in"] == "0"
    assert "packets_out" not in fields
    assert fields["esp_proposal"] == "AES_GCM_16_256"
    assert "Installed on this client" in (report / "scan.rich.txt").read_text()
    events = (report / "scan.nuclei.jsonl").read_text().splitlines()
    assert {json.loads(line)["meta"]["qureddy:finding_id"] for line in events} == {
        f["id"] for f in data["findings"]
    }
