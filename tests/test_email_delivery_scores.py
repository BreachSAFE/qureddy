# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Saved deliveries → isolated signature and TLS evidence → order-independent assessment."""

from __future__ import annotations

import json
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from qureddy.core.email import DKIMSignature
from qureddy.core.email_policy import DeliveryContext
from qureddy.core.email_score import delivery_scores, score_email
from qureddy.core.models import EmailDomainTarget
from qureddy.core.vocabulary import AxisStatus, HndlExposure, PqcSupport
from qureddy.scanners.email.posture import assess_email_posture
from qureddy.scanners.email.report import _asset, import_email

if TYPE_CHECKING:
    from qureddy.core.email_score import EmailScore
    from qureddy.core.models import ScanResult

_DELIVERY = Path(__file__).parent / "fixtures/email/delivery.json"


def _second(tmp_path: Path, *, verified: bool = True, **transport: object) -> ScanResult:
    """Model a distinct saved message while retaining the captured signing method."""
    data = json.loads(_DELIVERY.read_bytes())
    local = data["local"]
    local["run_id"] = "f" * 32
    local["dkim"].update(verified=verified, message_sha256="a" * 64, signature_sha256="b" * 64)
    local["transport"].update(transport)
    path = tmp_path / "second.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return import_email(None, path)


def _delivery(scan: ScanResult) -> ScanResult:
    """Keep each receipt's evidence IDs stable while assigning it a separate delivery asset."""
    assert isinstance(scan.target, EmailDomainTarget)
    (context,) = (row.email for row in scan.evidence if isinstance(row.email, DeliveryContext))
    child = _asset(scan.target, context.run_id)
    return scan.model_copy(
        update={
            "assets": (child,),
            "evidence": tuple(
                row.model_copy(update={"asset_id": child.id}) for row in scan.evidence
            ),
            "findings": tuple(
                item.model_copy(update={"asset_id": child.id}) for item in scan.findings
            ),
        }
    )


def _combine(first: ScanResult, second: ScanResult) -> ScanResult:
    """Replay both deliveries without importing stale summaries."""
    left, right = _delivery(first), _delivery(second)
    return first.model_copy(
        update={
            "assets": first.assets + left.assets + right.assets,
            "evidence": left.evidence + right.evidence,
            "findings": left.findings + right.findings,
        }
    )


def _grade(scan: ScanResult) -> EmailScore:
    return score_email(scan.evidence, scan.dkim_by_evidence())


def test_hybrid_support_does_not_mask_a_classical_route(tmp_path: Path) -> None:
    """A second exchange changes observed risk independently of evidence order."""
    hybrid = import_email(None, _DELIVERY)
    classical = _second(tmp_path, group="X25519")
    forward = _combine(hybrid, classical)
    reverse = _combine(classical, hybrid)
    assert _grade(forward) == _grade(reverse) == _grade(classical)
    posture = assess_email_posture(forward)
    assert posture == assess_email_posture(reverse)
    assert posture.hndl_exposure is HndlExposure.AT_RISK
    assert posture.axes.pqc_support is PqcSupport.HYBRID_OBSERVED
    assert posture.axes.key_exchange is AxisStatus.CLASSICAL
    assert {"classical_kex_negotiated", "hybrid_pqc_observed"} <= set(posture.reason_codes)


def test_adverse_delivery_cannot_borrow_a_pass(tmp_path: Path) -> None:
    """The selected transport, signature and assessment must all come from one context."""
    passed = import_email(None, _DELIVERY)
    failed = _second(tmp_path, verified=False, certificate_validation="fail")
    expected = _grade(failed)
    assert expected.status == "adverse"
    assert expected.signature_points == 0
    assert _grade(_combine(failed, passed)) == _grade(_combine(passed, failed)) == expected


def test_unknown_exchange_does_not_become_protected(tmp_path: Path) -> None:
    """A missing measurement cannot inherit a hybrid claim from a different route."""
    hybrid = import_email(None, _DELIVERY)
    incomplete = _second(tmp_path, group=None)
    posture = assess_email_posture(_combine(hybrid, incomplete))
    assert posture.hndl_exposure is HndlExposure.UNKNOWN
    assert posture.axes.pqc_support is PqcSupport.HYBRID_OBSERVED
    assert posture.axes.key_exchange is AxisStatus.UNKNOWN


@pytest.mark.parametrize("mismatch", ["asset", "digest", "author", "examination"])
def test_unlinked_signature_cannot_improve_score_or_posture(mismatch: str) -> None:
    """Replay must not accept an otherwise eligible pass on an unrelated message."""
    scan = import_email(None, _DELIVERY)
    sig, hop = scan.evidence
    assert isinstance(sig.email, DKIMSignature)
    assert isinstance(hop.email, DeliveryContext)
    if mismatch == "asset":
        sig = sig.model_copy(update={"asset_id": "unrelated"})
    else:
        changed = {
            "digest": {"message_sha256": "a" * 64},
            "author": {"author_domain": "another.example"},
            "examination": {"dkim_examination": "unexamined"},
        }[mismatch]
        hop = hop.model_copy(update={"email": hop.email.model_copy(update=changed)})
    altered = scan.model_copy(update={"evidence": (sig, hop)})
    score = _grade(altered)
    assert score.signature_points is score.dkim_points is None
    assert score.signature_methods == score.signature_policies == ()
    posture = assess_email_posture(altered)
    assert "dkim_pass" not in posture.reason_codes
    assert "pass" not in score.dkim


def test_conflicting_transport_projection_cannot_establish_a_hybrid_exchange(
    tmp_path: Path,
) -> None:
    """The flattened TLS fields and their source receipt must agree on the same group."""
    classical = _second(tmp_path, group="X25519")
    sig, hop = classical.evidence
    altered = hop.model_copy(update={"negotiated_group": "X25519MLKEM768"})
    scan = classical.model_copy(update={"evidence": (sig, altered)})
    assert _grade(scan).smtp_tls_points is None
    posture = assess_email_posture(scan)
    assert posture.axes.key_exchange is AxisStatus.UNKNOWN
    assert posture.hndl_exposure is HndlExposure.UNKNOWN
    assert "Hybrid components" not in " ".join(posture.display.evaluation.observed_facts)


def test_dns_only_evidence_has_no_provider_or_delivery_credit(tmp_path: Path) -> None:
    """A saved DNS record cannot establish message authentication or a TLS negotiation."""
    record = {
        "name": "qureddy.test",
        "rrtype": "TXT",
        "source": "lab",
        "values": ["unrelated-lab-record"],
        "observed_at": "2026-12-24T21:53:53Z",
    }
    profile = tmp_path / "dns.json"
    profile.write_text(json.dumps({"domain": "qureddy.test", "dns": [record]}), encoding="utf-8")
    only_dns = import_email(None, profile)
    (dns,) = only_dns.evidence
    assert dns.dns
    assert dns.dns.rrset_sha256
    grade = _grade(only_dns)
    assert grade.scope == "policy"
    assert grade.status == "insufficient"
    assert grade.score is None
    posture = assess_email_posture(only_dns)
    assert posture.headline.startswith("Published email policy only.")
    assert "email_dns" in posture.reason_codes
    assert "DNS policy · 1 of 5 controls assessed" in posture.display.evaluation.observed_facts
    assert "SMTP transport · Not assessed" in posture.display.evaluation.observed_facts
    assert "Postmaster" not in posture.headline
    assert posture.evidence_refs == (dns.id,)


def test_known_plaintext_is_adverse_despite_other_hybrid_hop(tmp_path: Path) -> None:
    """Transport failure keeps precedence even when only the signature is gradable."""
    first = import_email(None, _DELIVERY)
    second = _second(tmp_path, outcome="plaintext", tls=None, cipher=None, group=None)
    batch = _combine(first, second)
    assert _grade(batch) == _grade(second)
    assert _grade(batch).status == "adverse"
    assert _grade(batch).scope == "message"
    assert assess_email_posture(batch).hndl_exposure is HndlExposure.AT_RISK


def test_equal_delivery_grades_choose_same_evidence_id(tmp_path: Path) -> None:
    """A tie preserves both individual evidence sets and selects one consistently."""
    first = import_email(None, _DELIVERY)
    second = _second(tmp_path)
    batch = _combine(first, second)
    individual = delivery_scores(batch.evidence, batch.dkim_by_evidence())
    assert individual == {
        first.evidence[-1].id: _grade(first),
        second.evidence[-1].id: _grade(second),
    }
    assert _grade(batch) == _grade(_combine(second, first)) == individual[min(individual)]
    assert assess_email_posture(batch).hndl_exposure is HndlExposure.PROTECTED


def test_policy_only_row_cannot_replace_available_message_grade(tmp_path: Path) -> None:
    """Keep message and policy scores separate in a combined import."""
    message = import_email(
        None, _DELIVERY.with_suffix(".eml"), key_file=_DELIVERY.with_name("delivery-key.txt")
    )
    row = {"run_id": "f" * 32, "author_domain": "qureddy.test", "policy": {"dmarc": "reject"}}
    policy = tmp_path / "policy.json"
    policy.write_text(json.dumps({"local": row}), encoding="utf-8")
    batch = _combine(import_email(None, policy), message)
    assert _grade(batch) == _grade(message)


def test_two_contexts_cannot_share_a_delivery_asset(tmp_path: Path) -> None:
    original = import_email(None, _DELIVERY)
    other = _second(tmp_path)
    ambiguous = original.model_copy(update={"evidence": original.evidence + other.evidence})
    with pytest.raises(ValueError, match="duplicate delivery asset"):
        _grade(ambiguous)


def test_ambiguous_delivery_identity_fails_closed(tmp_path: Path) -> None:
    """Replay cannot implicitly overwrite the first grade under the same reference."""
    original = import_email(None, _DELIVERY)
    altered = _second(tmp_path, group="X25519")
    sig, context = altered.evidence
    duplicate = context.model_copy(update={"id": original.evidence[-1].id})
    conflict = altered.model_copy(update={"evidence": (sig, duplicate)})
    with pytest.raises(ValueError, match="duplicate delivery evidence ID"):
        _grade(_combine(original, conflict))


def test_unrecorded_transport_cannot_borrow_hybrid_protection(tmp_path: Path) -> None:
    """A message with no SMTP receipt has no evidence of transport protection."""
    message = import_email(None, _DELIVERY.with_suffix(".eml"))
    hybrid = _second(tmp_path)
    assessment = assess_email_posture(_combine(message, hybrid))
    assert assessment == assess_email_posture(_combine(hybrid, message))
    assert assessment.hndl_exposure is HndlExposure.UNKNOWN
    assert assessment.axes.key_exchange is AxisStatus.UNKNOWN
    assert assessment.axes.pqc_support is PqcSupport.HYBRID_OBSERVED


def test_unchecked_certificate_still_needs_review_after_a_pass(tmp_path: Path) -> None:
    """The presence of one peer check cannot establish every route was checked."""
    passed = _second(tmp_path, certificate_validation="pass")
    data = json.loads(_DELIVERY.read_bytes())
    data["local"]["transport"]["certificate_validation"] = "unchecked"
    path = tmp_path / "unchecked.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    unchecked = import_email(None, path)
    posture = assess_email_posture(_combine(passed, unchecked))
    assert "certificate" in posture.recommended_action


def test_failed_checks_remain_visible_in_the_batch_headline(tmp_path: Path) -> None:
    """A hybrid exchange alone cannot establish certificate or signature validity."""
    passed = import_email(None, _DELIVERY)
    failed = _second(tmp_path, verified=False, certificate_validation="fail")
    posture = assess_email_posture(_combine(passed, failed))
    assert "DKIM" in posture.headline
    assert "certificate" in posture.headline
    assert "failed" in posture.headline
