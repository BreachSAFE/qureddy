# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Resolve observed wire names into one namespaced identifier contract."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import TYPE_CHECKING

from qureddy.core.registry_identifiers import RegistryIdentifier
from qureddy.core.tls_cipher_suites import cipher_suite_identity

if TYPE_CHECKING:
    from qureddy.core.models import Asset, Evidence, Finding, ReportTarget


_TLS_GROUPS = {
    "ffdhe2048": "ffdhe2048",
    "ffdhe3072": "ffdhe3072",
    "ffdhe4096": "ffdhe4096",
    "ffdhe6144": "ffdhe6144",
    "ffdhe8192": "ffdhe8192",
    "p-256": "secp256r1",
    "p-384": "secp384r1",
    "p-521": "secp521r1",
    "prime256v1": "secp256r1",
    "secp256r1": "secp256r1",
    "secp384r1": "secp384r1",
    "secp521r1": "secp521r1",
    "x25519": "x25519",
    "x25519mlkem768": "x25519mlkem768",
    "secp256r1mlkem768": "secp256r1mlkem768",
    "secp384r1mlkem1024": "secp384r1mlkem1024",
    "x448": "x448",
}

_PROTOCOL_NAMESPACES = {
    "tls": "iana",
    "ssh": "ssh",
    "ike": "ike",
}


def asset_protocol_identifiers(
    asset: Asset, target: ReportTarget
) -> tuple[RegistryIdentifier, ...]:
    """Resolve identifiers carried by the logical asset, including STARTTLS mode."""
    values: list[RegistryIdentifier] = []
    if asset.protocol_version is not None:
        values.append(_protocol_version(asset.protocol, asset.protocol_version))
    if target.starttls_mode is not None:
        values.append(_known("starttls", target.starttls_mode.value, case_sensitive=False))
    return _unique(values)


def evidence_protocol_identifiers(
    evidence: Evidence, target: ReportTarget
) -> tuple[RegistryIdentifier, ...]:
    """Resolve one evidence record without inferring an unobserved registry value."""
    values: list[RegistryIdentifier] = []
    if evidence.protocol_version is not None:
        values.append(_protocol_version(evidence.protocol, evidence.protocol_version))
    if evidence.protocol == "tls":
        values.extend(_tls_cipher_identifiers(evidence.cipher_suite))
        if (
            evidence.negotiated_group is not None
            and evidence.negotiated_group != evidence.cipher_suite
        ):
            values.append(_tls_group_identifier(evidence.negotiated_group))
    elif evidence.protocol == "ssh":
        values.extend(_ssh_identifiers(evidence))
    elif evidence.protocol == "ike" and evidence.ike_group_id is not None:
        values.append(_known("ike-transform", str(evidence.ike_group_id)))
    if target.starttls_mode is not None and evidence.protocol == "tls":
        values.append(_known("starttls", target.starttls_mode.value, case_sensitive=False))
    return _unique(values)


def finding_protocol_identifiers(
    finding: Finding, evidence: Mapping[str, Evidence]
) -> tuple[RegistryIdentifier, ...]:
    """Carry the union of identifiers from the evidence supporting one finding."""
    values = [
        identifier
        for evidence_id in finding.evidence_ids
        for identifier in evidence[evidence_id].protocol_identifiers
    ]
    return _unique(values)


def _tls_cipher_identifiers(cipher_suite: str | None) -> list[RegistryIdentifier]:
    if cipher_suite is None:
        return []
    canonical, identifiers = cipher_suite_identity(cipher_suite)
    if not identifiers:
        return [_unknown(cipher_suite)]
    values = [_known("iana", canonical)]
    for value in identifiers:
        namespace = "iana" if value.startswith("0x") or value == canonical else "openssl"
        values.append(_known(namespace, value))
    return values


def tls_group_name(value: str) -> str | None:
    """Resolve only complete names and aliases from the TLS supported groups registry."""
    return _TLS_GROUPS.get(value.casefold())


def _tls_group_identifier(value: str) -> RegistryIdentifier:
    canonical = tls_group_name(value)
    return _known("iana", canonical) if canonical is not None else _unknown(value)


def _ssh_identifiers(evidence: Evidence) -> list[RegistryIdentifier]:
    values = [evidence.algorithm, evidence.negotiated_group]
    return [_known("ssh", value) for value in values if value is not None]


def _protocol_version(protocol: str, value: str) -> RegistryIdentifier:
    """Keep known protocol registries distinct and unknown names lossless."""
    namespace = _PROTOCOL_NAMESPACES.get(protocol)
    return _known(namespace, value, case_sensitive=False) if namespace else _unknown(value)


def _known(namespace: str, value: str, *, case_sensitive: bool = True) -> RegistryIdentifier:
    return RegistryIdentifier(namespace=namespace, value=value, case_sensitive=case_sensitive)


def _unknown(value: str) -> RegistryIdentifier:
    return _known("unknown", value)


def _unique(values: Iterable[RegistryIdentifier]) -> tuple[RegistryIdentifier, ...]:
    return tuple(
        sorted(
            {(item.namespace, item.value, item.case_sensitive): item for item in values}.values(),
            key=lambda item: (item.namespace, item.value, item.case_sensitive),
        )
    )
