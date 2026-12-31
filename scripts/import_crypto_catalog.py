# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Verify the signed catalog bundle before updating QuReddy's packaged registry."""

from __future__ import annotations

import argparse
import hashlib
import re
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import TYPE_CHECKING

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key

from qureddy.core.crypto_catalog import CatalogDefinition, compile_catalog

if TYPE_CHECKING:
    from qureddy.core.crypto_catalog import CatalogReceipt

_CONTEXT = b"breachsafe-catalog-snapshot-v1"
_REGISTRY = "crypto-registry.json"
_TARGET = Path(__file__).resolve().parents[1] / "src" / "qureddy" / "data" / _REGISTRY


def _verified_manifest(bundle: Path, trusted_key: Path) -> bytes:
    """Authenticate the raw manifest under the independently provisioned public key."""
    if trusted_key.resolve().is_relative_to(bundle.resolve()):
        raise ValueError("Supply an independent public key outside the bundle")
    key = load_pem_public_key(trusted_key.read_bytes())
    if not isinstance(key, MLDSA87PublicKey):
        raise ValueError("Expected an ML-DSA-87 public key")
    manifest = (bundle / "SHA512SUMS").read_bytes()
    signature = (bundle / "SHA512SUMS.mldsa87.sig").read_bytes()
    try:
        key.verify(signature, manifest, _CONTEXT)
    except InvalidSignature as exc:
        raise ValueError("Invalid catalog signature") from exc
    return manifest


def import_catalog(
    bundle: Path, trusted_key: Path, approved_commit: str, destination: Path
) -> CatalogReceipt:
    """Bind both files to the approved revision, compile the registry and install its exact bytes."""
    if not re.fullmatch(r"[0-9a-f]{40}", approved_commit):
        raise ValueError("Expected a full lowercase 40-character catalog commit ID")
    manifest = _verified_manifest(bundle, trusted_key)
    # Rebuild the signed lines in order. All paths come from the approved revision or constants.
    archive = bundle / f"breachsafe-catalog-{approved_commit}.tar.gz"
    with archive.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha512").hexdigest()
    raw = (bundle / _REGISTRY).read_bytes()
    expected = f"{digest}  {archive.name}\n{hashlib.sha512(raw).hexdigest()}  {_REGISTRY}\n"
    if manifest != expected.encode("ascii"):
        raise ValueError("Catalog manifest differs from the approved filenames or file digests")

    definition = CatalogDefinition.model_validate_json(raw)
    if definition.registry_id != "qureddy.crypto":
        raise ValueError("Expected registry_id qureddy.crypto")
    catalog = compile_catalog(definition, content_sha256=hashlib.sha256(raw).hexdigest())
    with TemporaryDirectory(dir=destination.parent) as work:
        staged = Path(work) / _REGISTRY
        staged.write_bytes(raw)
        staged.replace(destination)
    return catalog.receipt


def main() -> None:
    """Import one approved bundle from a local maintainer workspace."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("trusted_key", type=Path)
    parser.add_argument("approved_commit")
    args = parser.parse_args()
    try:
        receipt = import_catalog(args.bundle, args.trusted_key, args.approved_commit, _TARGET)
    except (OSError, ValueError, UnsupportedAlgorithm) as exc:
        parser.error(str(exc))
    print(f"Imported {receipt.registry_id} {receipt.registry_version} from {args.approved_commit}")
    print(f"{receipt.sha256}  {_REGISTRY}")


if __name__ == "__main__":
    main()
