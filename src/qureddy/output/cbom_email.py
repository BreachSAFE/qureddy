# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Project a saved DKIM signature and its public key into the shared CBOM."""

from __future__ import annotations

from typing import TYPE_CHECKING

from cyclonedx.model import Property

from qureddy.core.email import MailDelivery, PostmasterReport
from qureddy.output.cbom_assets import add_algorithm_component, algorithm_ref
from qureddy.output.cbom_components import signature_algorithm_properties
from qureddy.output.cbom_findings import _stable_evidence_keys
from qureddy.output.cbom_public_key import add_public_key_material

if TYPE_CHECKING:
    from cyclonedx.model.bom import Bom

    from qureddy.core.email import DKIMSignature
    from qureddy.core.models import ScanResult


def add_email_components(
    bom: Bom, result: ScanResult, provides_edges: dict[str, list[str]]
) -> None:
    """Bind the key to the signature scheme. The generic TLS emitter owns SMTP sessions."""
    if result.target.scheme != "email":
        return
    refs = _stable_evidence_keys(result)
    for item in result.evidence:
        # Dojo stores full evidence IDs. CBOM annotations use document-local references.
        bom.metadata.properties.add(
            Property(name=f"qureddy:email.{refs[item.id]}.id", value=item.id)
        )
        data = item.email
        if isinstance(data, PostmasterReport):
            bom.metadata.properties.add(
                Property(name="qureddy:email.postmaster", value=data.model_dump_json())
            )
        if isinstance(data, MailDelivery):
            _add_signature(bom, data.dkim, item.classical_security_level, provides_edges)


def _add_signature(
    bom: Bom, sig: DKIMSignature, strength: int | None, provides_edges: dict[str, list[str]]
) -> None:
    """Preserve key identity even when a sender rotates a selector."""
    key = sig.public_key
    name = sig.signature_algorithm
    ref = algorithm_ref(name)
    add_algorithm_component(
        bom,
        name=name,
        ref=ref,
        provides_edges=provides_edges,
        algorithm_properties=signature_algorithm_properties(name, strength),
        properties=(
            Property(name="qureddy:email.dkim.domain", value=sig.domain),
            Property(name="qureddy:email.dkim.selector", value=sig.selector),
            Property(name="qureddy:email.dkim.verified", value=str(sig.verified).lower()),
            Property(name="qureddy:email.dkim.spki_sha256", value=key.spki_sha256),
            Property(name="qureddy:email.dkim.message_sha256", value=sig.message_sha256),
            Property(name="qureddy:email.dkim.signed_headers", value=", ".join(sig.signed_headers)),
        ),
    )
    # A historical receipt does not establish current key lifecycle state.
    add_public_key_material(
        bom,
        ref=f"crypto/key/dkim-{key.spki_sha256}",
        name=f"{key.algorithm}-{key.bits} DKIM {key.owner}",
        algorithm_ref=ref,
        provides_edges=provides_edges,
        size=key.bits,
        state=None,
    )
