# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Wallet crypto-asset components for the CycloneDX emitter.

Mirrors `cbom_ssh.py`: a per-protocol module that selects its own evidence and
hands it to the shared `add_algorithm_assets` loop. The wallet scanner records
the signing algorithm as `wallet.signature` evidence, which
`add_algorithm_components` skips because a wallet key is a signature algorithm
and not a TLS key-exchange group.

Every Bitcoin and Ethereum account signs on secp256k1, so the shared signature
classifier carries it at CycloneDX level 0: none of the NIST categories are met,
since Shor solves the elliptic curve discrete logarithm outright.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from cyclonedx.model import Property
from cyclonedx.model.crypto import AlgorithmProperties, CryptoFunction, CryptoPrimitive

from qureddy.core.vocabulary import WALLET_SIGNATURE_EVIDENCE
from qureddy.output.cbom_assets import (
    add_algorithm_assets,
    add_algorithm_component,
    algorithm_ref,
    select_by_evidence_type,
)
from qureddy.output.cbom_components import signature_algorithm_properties
from qureddy.output.cbom_public_key import add_public_key_component, add_public_key_material

if TYPE_CHECKING:  # pragma: no cover - typing only
    from cyclonedx.model.bom import Bom

    from qureddy.core.models import Evidence, ScanResult

#: Evidence type carrying one public key the chain lane read from a spend.
_PUBKEY_EVIDENCE = "pubkey"
#: What the scanner recovers is an EC point on this curve, so the shared
#: classifier is called with the x509 algorithm name every other caller uses.
_EC_ALGORITHM = "id-ecPublicKey"
_CURVE = "secp256k1"
_KEY_SIZE_BITS = 256

_WALLET_HASHES: dict[str, tuple[int, str]] = {
    "btc": (80, "RIPEMD-160"),
    "ltc": (80, "RIPEMD-160"),
    "eth": (128, "Keccak-256"),
}


def _wallet_script(result: ScanResult) -> str:
    """Return the decoded Bitcoin script class, or the conservative default."""
    finding = next((item for item in result.findings if item.finding_type == "script.type"), None)
    if finding is None:
        return "p2pkh"
    _, _, script = finding.title.partition(": ")
    return script


def wallet_identity_properties(result: ScanResult) -> list[Property]:
    """Project canonical wallet identity facts onto the CBOM endpoint (#1007)."""
    if result.target.scheme not in {"btc", "ltc", "eth"}:
        return []
    values: dict[str, str] = {"scheme": result.target.scheme}
    for finding in result.findings:
        if finding.finding_type in {"chain", "script.type", "address.encoding", "network"}:
            _name, separator, value = finding.title.partition(": ")
            if separator and value:
                values[finding.finding_type] = value
    properties = [
        Property(name="qureddy:wallet.scheme", value=values["scheme"]),
    ]
    if result.target.subject:
        properties.append(Property(name="qureddy:wallet.subject", value=result.target.subject))
    field_names = {
        "chain": "qureddy:wallet.chain",
        "script.type": "qureddy:wallet.address_type",
        "address.encoding": "qureddy:wallet.address_encoding",
        "network": "qureddy:wallet.network",
    }
    properties.extend(
        Property(name=field_names[key], value=values[key]) for key in field_names if key in values
    )
    return properties


def _wallet_hash_properties(name: str) -> AlgorithmProperties:
    """Describe the collision resistance of a hash used by a wallet address."""
    bits = 128 if name in {"SHA-256", "SHA-256d", "Keccak-256", "BIP-340-tagged-hash"} else 80
    return AlgorithmProperties(
        primitive=CryptoPrimitive.HASH,
        classical_security_level=bits,
        crypto_functions=[CryptoFunction.DIGEST],
    )


def _add_wallet_hash_components(
    bom: Bom, result: ScanResult, provides_edges: dict[str, list[str]]
) -> None:
    """Inventory address-derivation hashes without claiming preimage resistance.

    Bitcoin-family addresses use HASH160 (SHA-256 followed by RIPEMD-160); the
    outer Base58Check checksum is also SHA-256 but does not change the algorithm
    inventory. Ethereum account addresses and EIP-55 checksums use Keccak-256.
    ``classicalSecurityLevel`` is therefore explicitly the collision bound.
    """
    hash_names: tuple[str, ...]
    if result.target.scheme in {"btc", "ltc"}:
        script = _wallet_script(result)
        if script in {"p2pkh", "p2sh"}:
            # HASH160 plus Base58Check's double-SHA-256 checksum.
            hash_names = ("SHA-256", "RIPEMD-160", "SHA-256d")
        elif script == "v1_p2tr":
            # BIP-341/340 tagged hashes are SHA-256 constructions, not a new
            # digest primitive. Keep the construction visible as its own asset.
            hash_names = ("SHA-256", "BIP-340-tagged-hash")
        elif script == "v0_p2wsh":
            hash_names = ("SHA-256",)
        else:
            hash_names = ("SHA-256", "RIPEMD-160")
    elif result.target.scheme == "eth":
        hash_names = ("Keccak-256",)
    else:
        return
    for name in hash_names:
        add_algorithm_component(
            bom,
            name=name,
            ref=algorithm_ref(name),
            algorithm_properties=_wallet_hash_properties(name),
            provides_edges=provides_edges,
            properties=[Property(name="qureddy:resistance", value="collision")],
        )


def _recovered_keys(result: ScanResult) -> list[Evidence]:
    """Evidence carrying key bytes this scanner read.

    C2: only a key this scanner read counts. An Ethereum exposure conclusion is
    INFERRED from account state and reads no key material, so it emits nothing
    here.
    """
    return [
        item
        for item in result.evidence
        if item.evidence_type == _PUBKEY_EVIDENCE and item.public_key
    ]


def add_wallet_signature_components(
    bom: Bom, result: ScanResult, provides_edges: dict[str, list[str]]
) -> None:
    """Emit the account's signing algorithm, and its published key when read."""
    _add_wallet_hash_components(bom, result, provides_edges)
    add_algorithm_assets(
        bom,
        result,
        provides_edges,
        select=select_by_evidence_type(WALLET_SIGNATURE_EVIDENCE),
        algorithm_properties=signature_algorithm_properties,
    )
    keys = _recovered_keys(result)
    if not keys:
        return
    # The key's algorithm, through the shared emitter a TLS certificate's subject
    # key and an SSH host key go through. The curve is passed because size alone
    # does not identify one: P-256 and secp256k1 are both 256-bit, and without it
    # the account key and an EC indexer certificate share a single component.
    add_public_key_component(bom, _EC_ALGORITHM, _KEY_SIZE_BITS, provides_edges, curve=_CURVE)
    # The keys themselves, through the shared emitter TLS ephemeral keys use.
    # CycloneDX calls this related-crypto-material of type public-key.
    for item in keys:
        key = item.public_key or ""
        add_public_key_material(
            bom,
            ref=f"crypto/related-material/wallet-pubkey-{key[:16]}",
            name=f"Account public key ({_CURVE})",
            algorithm_ref=algorithm_ref(f"EC-{_CURVE}"),
            provides_edges=provides_edges,
            size=_KEY_SIZE_BITS,
            value=key,
            key_format=item.public_key_format,
        )
