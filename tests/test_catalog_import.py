# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Verify a signed refresh against temporary files and an ephemeral signing key."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterator
from importlib.resources import files
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from scripts.import_crypto_catalog import import_catalog

from qureddy.core.crypto_catalog import CatalogCompileError


def _invalid_graphs(raw: bytes) -> Iterator[tuple[bytes, str]]:
    """Each document has one defect and will receive a valid signature."""
    invalid = json.loads(raw)
    kem = next(a for a in invalid["algorithms"] if a["id"] == "ml-kem-768")
    kem["facts"]["nist_quantum_security_level"] = 1
    yield json.dumps(invalid).encode(), "unreviewed_identities"

    altered = json.loads(raw)
    altered["nist_records"]["ml-kem"]["quantum_vulnerable"] = True
    yield json.dumps(altered).encode(), "unreviewed_guidance"

    dangling = json.loads(raw)
    kem = next(a for a in dangling["algorithms"] if a["id"] == "ml-kem-768")
    kem["nist_ref"]["status_indices"] = [99]
    yield json.dumps(dangling).encode(), "invalid_guidance"

    wrong = json.loads(raw)
    group = next(e for e in wrong["protocol_entries"] if e["id"] == "ikev2-ke.36")
    group["algorithms"][0]["algorithm_id"] = "ml-kem-512"
    yield json.dumps(wrong).encode(), "unreviewed_assignments"

    uncited = json.loads(raw)
    next(a for a in uncited["algorithms"] if a["id"] == "rsaencryption").pop("fact_source_refs")
    yield json.dumps(uncited).encode(), "uncited_identity"

    broken = json.loads(raw)
    broken["algorithms"].append(broken["algorithms"][0])
    yield json.dumps(broken).encode(), "duplicate_algorithm_id"


def test_refresh_installs_only_the_signed_compilable_bytes(tmp_path: Path) -> None:
    commit = "a" * 40
    bundle = tmp_path / "bundle"
    bundle.mkdir()
    key = MLDSA87PrivateKey.generate()
    trusted = tmp_path / "trusted.pem"
    trusted.write_bytes(
        key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    )
    archive = bundle / f"breachsafe-catalog-{commit}.tar.gz"
    archive.write_bytes(b"opaque archive")
    registry = bundle / "breachsafe-crypto-registry.json"
    target = tmp_path / "installed.json"
    raw = files("qureddy.data").joinpath(registry.name).read_bytes() + b"\n"

    def sign(data: bytes, context: bytes = b"breachsafe-catalog-snapshot-v1") -> None:
        registry.write_bytes(data)
        manifest = b"".join(
            f"{hashlib.sha512(p.read_bytes()).hexdigest()}  {p.name}\n".encode()
            for p in (archive, registry)
        )
        (bundle / "SHA512SUMS").write_bytes(manifest)
        (bundle / "SHA512SUMS.mldsa87.sig").write_bytes(key.sign(manifest, context))

    sign(raw)
    receipt = import_catalog(bundle, trusted, commit, target)
    assert receipt.sha256 == hashlib.sha256(raw).hexdigest()
    assert target.read_bytes() == raw

    target.write_bytes(b"previous")
    archive.write_bytes(b"replaced")
    with pytest.raises(ValueError, match="manifest"):
        import_catalog(bundle, trusted, commit, target)
    sign(raw, b"wrong-context")
    with pytest.raises(ValueError, match="signature"):
        import_catalog(bundle, trusted, commit, target)
    invalid = json.loads(raw)
    invalid["registry_id"] = "different"
    sign(json.dumps(invalid).encode())
    with pytest.raises(ValueError, match="registry_id"):
        import_catalog(bundle, trusted, commit, target)
    invalid["registry_id"] = "breachsafe.crypto"
    for field in ("$schema", "schema_version", "source_refs"):
        owner = invalid["protocol_entries"][0] if field == "source_refs" else invalid
        saved = owner.pop(field)
        sign(json.dumps(invalid).encode())
        with pytest.raises(ValueError, match=re.escape(field)):
            import_catalog(bundle, trusted, commit, target)
        owner[field] = saved

    for document, error in _invalid_graphs(raw):
        sign(document)
        with pytest.raises(CatalogCompileError, match=error):
            import_catalog(bundle, trusted, commit, target)
        assert target.read_bytes() == b"previous"
