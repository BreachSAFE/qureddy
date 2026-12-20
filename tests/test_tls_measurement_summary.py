# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Cross-format contracts for measured TLS transport and key exchange."""

from __future__ import annotations

import io
import json
import re

import pytest

from qureddy.core.ids import canonicalize_scan_result
from qureddy.core.vocabulary import ProbeRole, StartTLSMode
from qureddy.output.cbom import build_cbom_payload
from qureddy.output.json import render_json
from qureddy.output.jsonl import render_jsonl
from qureddy.output.rich4.render import render_rich4
from qureddy.scanners.common.posture import build_scan_summary
from qureddy.scanners.tls.scanner import TLSScanner
from tests._cbom_fixtures import _build_result


@pytest.mark.parametrize(("mode", "expected"), [(StartTLSMode.SMTP, "smtp"), (None, "direct")])
def test_transport_follows_target_on_same_port(mode: StartTLSMode | None, expected: str) -> None:
    """An upgrade is a measurement parameter even on the default TLS port."""
    result = _build_result()
    target = result.target.model_copy(update={"starttls_mode": mode})
    result = canonicalize_scan_result(result.model_copy(update={"target": target}))
    document, lines, console = io.StringIO(), io.StringIO(), io.StringIO()
    render_json(result, document)
    render_jsonl(result, lines)
    render_rich4(result, console)
    payload = json.loads(document.getvalue())
    summary = json.loads(lines.getvalue().splitlines()[-1])
    for view in (payload["scan"], payload["summary"], summary):
        assert view["transport_mode"] == expected
        assert view.get("starttls_mode") == mode
    assert re.search(rf"transport_mode\s+{expected}\b", console.getvalue())
    assert ("starttls_mode" in console.getvalue()) is (mode is not None)


def test_nist_summary_keeps_negotiation_separate_from_capability() -> None:
    """A stronger alternative and a classical control do not change the primary result."""
    result = _build_result()
    evidence = [
        result.evidence[0].model_copy(
            update={
                "id": identifier,
                "negotiated_group": group,
                "probe_role": role,
                "nist_quantum_security_level": level,
            }
        )
        for identifier, group, role, level in (
            ("ev-1", "X25519MLKEM768", ProbeRole.HYBRID_READINESS, 3),
            ("ev-2", "SecP384r1MLKEM1024", ProbeRole.HYBRID_COVERAGE, 5),
            ("ev-3", "X25519", ProbeRole.CLASSICAL_CONTROL, 0),
        )
    ]
    summary = build_scan_summary(
        result.target, list(result.findings), evidence, None, protocol="tls"
    )
    result = result.model_copy(update={"evidence": tuple(evidence), "summary": summary})
    document, lines, console = io.StringIO(), io.StringIO(), io.StringIO()
    render_json(result, document)
    render_jsonl(result, lines)
    render_rich4(result, console)
    expected = {"negotiated": 3, "best_offered": 5, "floor": 0}
    serialized = json.loads(document.getvalue())["summary"]
    assert serialized["nist_levels"] == expected
    assert serialized["nist_quantum_security_level_max"] == 5
    assert json.loads(lines.getvalue().splitlines()[-1])["nist_levels"] == expected
    properties = build_cbom_payload(result, reproducible=True)["metadata"]["properties"]
    values = {item["name"]: item["value"] for item in properties}
    assert "NIST levels" not in console.getvalue()
    for name, category in expected.items():
        assert values[f"qureddy:scan.nist.{name}"] == str(category)
        label = name.replace("_", " ")
        assert re.search(rf"NIST {label}\s+{category}\b", console.getvalue())


def test_conflicting_starttls_identity_fails_before_connecting() -> None:
    """Programmatic clients must supply the same mode to the scanner and target."""
    target = _build_result().target.model_copy(update={"starttls_mode": StartTLSMode.SMTP})
    with pytest.raises(ValueError, match="STARTTLS modes disagree"):
        TLSScanner(starttls=StartTLSMode.MYSQL).scan(target)
