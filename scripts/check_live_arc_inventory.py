# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Check #1920 against an ARC-signed MailHog original and its live DNS keys."""

from __future__ import annotations

import json
from contextlib import closing
from datetime import UTC, datetime
from typing import TYPE_CHECKING

from qureddy.core.email import DNS_DKIM_SOURCE, EmailReceipt
from qureddy.core.email_policy import DeliveryContext
from qureddy.core.models import ScanResult
from qureddy.output.cbom import build_cbom_payload
from qureddy.output.cbom_assets import algorithm_ref
from qureddy.scanners.common.dns_resolver import lab_resolver
from qureddy.scanners.email.eml import parse_message
from qureddy.scanners.email.mailhog import _candidate, _connection, _search
from qureddy.scanners.email.publisher import policy_records, policy_target
from qureddy.scanners.email.report import _build_report
from qureddy.scanners.email.signing_dns import SigningDNS

if TYPE_CHECKING:
    from qureddy.core.email import MailDelivery
    from qureddy.core.email_arc import ARCObservation

_ZONE = "qureddy.test"
_INBOX = "http://127.0.0.1:8025"
_METHOD = "rsa-sha256"


def _require(ok: bool, message: str) -> None:
    if not ok:
        raise SystemExit(message)


def _uniform_chain(msg: MailDelivery) -> bool:
    """This check expects one method and one size. A mixed set can be valid too."""
    if msg.signatures or not (arc := msg.arc) or arc.verification != "pass":
        return False
    return arc.algorithm == _METHOD and arc.key_bits is not None


def _originals(keys: SigningDNS) -> tuple[MailDelivery, MailDelivery]:
    """Select a verified ARC-only chain and separate DKIM delivery for deduplication."""
    with closing(_connection(_INBOX)) as client:
        page = _search(client, _ZONE)
    chain = signed = None
    for item in page:
        if not (candidate := _candidate(item, _ZONE)):
            continue
        msg = parse_message(candidate[1], profile=keys, recovery="report").local
        if not msg or msg.author_domain != _ZONE:
            continue
        if _uniform_chain(msg):
            chain = msg
        if not msg.arc and any(
            sig.verdict == "pass" and sig.signature_algorithm == _METHOD for sig in msg.signatures
        ):
            signed = msg
        if chain and signed:
            return chain, signed
    raise SystemExit("Need a uniform RSA-SHA256 ARC-only pass and a separate DKIM pass in MailHog.")


def _check(result: ScanResult, bits: int) -> None:
    """Use real key size and ensure the annotation resolves to one signature component."""
    result = ScanResult.model_validate_json(result.model_dump_json())
    (finding,) = (f for f in result.findings if f.rule_id == "email.arc")
    actual = (finding.algorithm, finding.primitive, finding.key_size)
    _require(actual == (_METHOD, "signature", bits), f"ARC finding mismatch {actual}")
    _require(result.summary.nist_quantum_security_levels == (0,), "Missing classical inventory")
    primary = next(row for row in result.evidence if row.id == finding.evidence_ids[0])
    if not isinstance(primary.email, DeliveryContext) or not (arc := primary.email.arc):
        raise SystemExit("ARC evidence lost on replay")
    _require(len(arc.signatures) == 2 * arc.sets, "Incomplete ARC sets")
    for sig in arc.signatures:
        expected = bits if sig.role == "seal" or sig.instance == arc.sets else None
        _require((sig.algorithm, sig.key_bits) == (_METHOD, expected), "Wrong ARC method or key")
    if result.summary.delivery_scores:
        score = result.summary.delivery_scores[primary.id]
        _require(result.quscore_for(finding) == score, "Wrong ARC delivery score")
    _check_cbom(result, arc)
    print(
        f"PASS deliveries={len(result.summary.delivery_scores) or 1}, ARC sets={arc.sets}, "
        f"signatures={len(arc.signatures)}, {actual}, NIST inventory 0, one component"
    )


def _check_cbom(result: ScanResult, arc: ARCObservation) -> None:
    """Both the annotation and the delivery must resolve to the shared algorithm."""
    bom = build_cbom_payload(result)
    ref = algorithm_ref(_METHOD)
    assets = [c for c in bom["components"] if c["bom-ref"] == ref]
    _require(len(assets) == 1, "Missing or duplicate signature component")
    props = assets[0]["cryptoProperties"]["algorithmProperties"]
    _require(props["primitive"] == "signature", "Wrong CBOM primitive")
    (annotation,) = (a for a in bom["annotations"] if "Rule ID: email.arc\n" in a["text"])
    _require(annotation["subjects"] == [ref], "Wrong CBOM annotation subject")
    contexts = [
        json.loads(p["value"])
        for p in bom["metadata"]["properties"]
        if p["name"].endswith(".context")
    ]
    _require(
        any(c.get("arc") == arc.model_dump(mode="json", exclude_none=True) for c in contexts),
        "Lost the ARC declaration or key binding in CBOM",
    )


def main() -> None:
    """Verify both ARC-only inventory and the shared method in a multi-delivery report."""
    local = lab_resolver(_ZONE)
    if not local or local.zone != _ZONE:
        raise SystemExit("Configure the loopback qureddy.test DNS resolver.")
    keys = SigningDNS(local)
    chain, signed = _originals(keys)
    if not chain.arc:
        raise SystemExit("Missing ARC chain")
    sizes = {saved.key.bits for saved in keys.keys(chain.arc.owners).values()}
    _require(len(sizes) == 1, "This check requires a uniform ARC key size.")
    bits = sizes.pop()
    policy = policy_records(_ZONE, local)
    for batch in ((chain,), (chain, signed)):
        owners = set(chain.arc.owners) | {sig.key_owner for msg in batch for sig in msg.signatures}
        records = tuple(r for r in keys.records if r.name in owners)
        receipt = EmailReceipt(domain=_ZONE, deliveries=batch, dns=policy + records)
        result = _build_report(
            policy_target(_ZONE), receipt, datetime.now(UTC), source=DNS_DKIM_SOURCE, resolved=True
        )
        _check(result, bits)


if __name__ == "__main__":
    main()
