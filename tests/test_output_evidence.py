# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Check evidence support independently of score arithmetic and report formatting."""

from __future__ import annotations

from typing import Any

import pytest
from scripts.output_evidence import evidence_errors


@pytest.fixture
def scan() -> dict[str, Any]:
    handshake = {
        "asset_id": "endpoint",
        "evidence_type": "tls.negotiation",
        "observation_type": "negotiated",
        "protocol_version": "TLSv1.3",
        "cipher_suite": "TLS_AES_256_GCM_SHA384",
        "handshake_signature": "ML-DSA-87",
        "negotiated_group": "MLKEM1024",
    }
    leaf = {
        "asset_id": "endpoint",
        "evidence_type": "tls.cert.signature",
        "observation_type": "observed",
        "certificate": {
            "certificate_role": "leaf",
            "signature_algorithm": "ML-DSA-87",
            "public_key_algorithm": "ML-DSA-87",
        },
    }
    legacy = [
        {
            "id": version,
            "asset_id": "endpoint",
            "runtime": "openssl",
            "protocol_version": version,
            "evidence_type": "tls.legacy.protocol",
            "observation_type": "not_offered",
        }
        for version in ("TLSv1", "TLSv1.1", "TLSv1.2")
    ]
    score = {
        "score": 850,
        "rating": "A+",
        "certificate_points": 90,
        "pq_kex_points": 180,
        "pq_groups_accepted": ["ML-KEM-1024", "X25519MLKEM768"],
        "factors": [{"category": "pq_kex", "factor": "ML-KEM-1024", "points": 180}],
    }
    hybrid = dict(handshake, negotiated_group="X25519MLKEM768")
    return {
        "scan": {"scanner_name": "tls"},
        "summary": {"quscore": score, "readiness": "transitional_hybrid"},
        "evidence": [handshake, hybrid, leaf, *legacy],
        "findings": [],
    }


def test_multiple_groups_preserve_one_supported_winner(scan):
    scan["evidence"].reverse()
    assert evidence_errors(scan) == []
    scan["summary"]["quscore"]["factors"][0]["factor"] = "X25519MLKEM768"
    assert "pq_kex" in evidence_errors(scan)[0]


def test_group_inventory_uses_negotiation_only(scan):
    scan["summary"]["quscore"]["pq_groups_accepted"].remove("X25519MLKEM768")
    assert "X25519MLKEM768" in evidence_errors(scan)[0]
    scan["evidence"][1].update(observation_type="not_offered", expected_group="X25519MLKEM768")
    assert evidence_errors(scan) == []
    scan["summary"]["quscore"]["pq_groups_accepted"].append("X25519MLKEM768")
    assert "unconfirmed" in evidence_errors(scan)[0]


def test_winning_factor_is_required_and_matches_pillar(scan):
    score = scan["summary"]["quscore"]
    score["pq_kex_points"] = 125
    assert "pq_kex" in evidence_errors(scan)[0]
    score["factors"] = [{"category": "cipher"}]
    assert "winning factor" in evidence_errors(scan)[0]


@pytest.mark.parametrize("scanner", ["ssh", "ike", "wallet", "cert"])
def test_endpoint_score_requires_applicable_scanner(scan, scanner):
    scan["scan"]["scanner_name"] = scanner
    assert scanner in evidence_errors(scan)[0]
    scan["summary"].pop("quscore")
    assert evidence_errors(scan) == []


@pytest.mark.parametrize(
    "change",
    [
        {"observation_type": "not_testable", "certificate": None},
        {"certificate": {"certificate_role": "intermediate", "signature_algorithm": "ML-DSA-87"}},
        {"certificate": {"chain": {"wire_index": 1}, "signature_algorithm": "ML-DSA-87"}},
        {"asset_id": "other"},
    ],
)
def test_handshake_does_not_prove_leaf(scan, change):
    scan["evidence"][2].update(change)
    assert any("certificate_points" in error for error in evidence_errors(scan))


@pytest.mark.parametrize(
    "change",
    [
        {"protocol_version": "TLSv1.2"},
        {"cipher_suite": "TLS_AES_128_GCM_SHA256"},
        {"negotiated_group": "MLKEM768", "expected_group": "MLKEM1024"},
        {"handshake_signature": "ML-DSA-65"},
        {"observation_type": "offered"},
        {"asset_id": "other"},
    ],
)
def test_mixing_negotiations_cannot_prove_a_plus(scan, change):
    scan["evidence"][0].update(change)
    assert any("A+" in error for error in evidence_errors(scan))


def test_missing_protocol_coverage_or_positive_lower_protocol_rejects_a_plus(scan):
    row = scan["evidence"].pop()
    scan["evidence"].append(dict(row, asset_id="other"))
    assert "A+" in evidence_errors(scan)[0]
    scan["evidence"].extend([row, dict(row, observation_type="offered")])
    assert "A+" in evidence_errors(scan)[0]


def test_negative_finding_requires_its_own_completed_probe_even_without_score(scan):
    scan["summary"].pop("quscore")
    row = scan["evidence"][-1]
    scan["findings"] = [
        {"rule_id": "tls.other"},
        dict(row, rule_id="tls.legacy.protocol_not_offered", evidence_ids=[row["id"]]),
    ]
    assert evidence_errors(scan) == []
    scan["evidence"].append(dict(row, id="other", runtime="other"))
    row["observation_type"] = "not_testable"
    assert "tls.legacy.protocol_not_offered" in evidence_errors(scan)[0]
