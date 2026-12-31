# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Redacted DNS observations → published cryptographic material and algorithm identities."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal

from qureddy.core.crypto_catalog.builtin import dnssec_name
from qureddy.core.dnssec import dnssec_algorithm

if TYPE_CHECKING:
    from collections.abc import Iterator, Mapping

    from qureddy.core.dns import DNSObservation
    from qureddy.core.dns_inventory import DNSKeyDetail, InventoryQuestion

# IANA DNSSEC mnemonics mapped to names accepted by the shared signature classifier.
# The original number and mnemonic stay on the observation.
_SHARED_OR_LEGACY_NAMES = {
    1: "RSA-MD5",
    3: "DSA-SHA1",
    5: "RSA-SHA1",
    6: "DSA-SHA1",
    7: "RSA-SHA1",
}


def signing_method(number: int) -> str:
    """Unknown DNS algorithms retain their number so distinct methods never collapse."""
    name = (
        dnssec_name(number, "dnssec.signing-method")
        or _SHARED_OR_LEGACY_NAMES.get(number)
        or dnssec_algorithm(number)
    )
    return f"DNSSEC-{number}" if name == "unknown" else name


@dataclass(frozen=True, slots=True)
class DNSMaterial:
    """A digest is a published value. Keys and signatures carry only fingerprints."""

    kind: Literal["public-key", "digest", "signature"]
    role: str
    identifier: str
    algorithm: str | None


def dns_materials(row: DNSObservation) -> Iterator[DNSMaterial]:
    """Keep each association's usage and selector, even when two digests coincide."""
    if not row.usable_response:
        return
    for assoc in row.tlsa:
        yield DNSMaterial(
            "digest",
            f"TLSA {assoc.usage} {assoc.selector} {assoc.matching_type}",
            assoc.association_digest,
            assoc.hash_algorithm,
        )
    for key in row.keys:
        yield DNSMaterial(
            "public-key", "DNSKEY", key.fingerprint_sha256, signing_method(key.algorithm)
        )
    for ds in row.delegations:
        yield DNSMaterial(
            "digest",
            f"DS {ds.key_tag} {ds.algorithm} {ds.digest_type}",
            ds.digest,
            ds.hash_algorithm,
        )
    for sig in row.details:
        if sig.fingerprint_sha256:
            yield DNSMaterial(
                "signature",
                f"RRSIG {sig.type_covered}",
                sig.fingerprint_sha256,
                signing_method(sig.algorithm),
            )


type DelegationState = Literal["parent_missing", "matched", "overlap", "different"]
_SHA256 = 2
_ZONE = 0x0100
_REVOKE = 0x0080


def _eligible_child_keys(
    answers: Mapping[InventoryQuestion, DNSObservation],
) -> tuple[DNSKeyDetail, ...]:
    """Require the entire child set to contain published, unrevoked zone keys."""
    child = answers["CDNSKEY"].keys
    if not child or not set(child).issubset(answers["DNSKEY"].keys):
        return ()
    if any(key.flags & (_ZONE | _REVOKE) != _ZONE for key in child):
        return ()
    return child


def _ds_identities(row: DNSObservation) -> set[tuple[int, int, str]]:
    """Use identical fields to compare the child signal and the parent delegation."""
    return {(ds.key_tag, ds.algorithm, ds.digest) for ds in row.delegations}


def compare_delegation(
    answers: Mapping[InventoryQuestion, DNSObservation],
) -> DelegationState | None:
    """Require each advertised SHA-256 digest to match an eligible published DNSKEY.

    One resolver observes one view of a rollover. RFC 9975 requires a parent to
    establish consistency across authorities before acting on these signals.
    """
    child = _eligible_child_keys(answers)
    if not child:
        return None
    parent = answers["DS"]
    cds = answers["CDS"]
    if any(d.digest_type != _SHA256 for d in (*cds.delegations, *parent.delegations)):
        return None
    expected = {(k.key_tag, k.algorithm, k.ds_sha256) for k in child}
    if expected != _ds_identities(cds):
        return None
    if not parent.delegations:
        return "parent_missing" if parent.status == "nodata" else None
    published = _ds_identities(parent)
    if published == expected:
        return "matched"
    return "overlap" if published & expected else "different"
