# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Fresh DKIM signatures → loopback TXT verification → saved batch → key inventory."""

from __future__ import annotations

import json
import socket
from base64 import b64encode
from concurrent.futures import ThreadPoolExecutor
from email.message import EmailMessage
from email.policy import SMTP
from email.utils import formatdate, make_msgid
from hashlib import sha256
from pathlib import Path
from typing import TYPE_CHECKING
from uuid import uuid4

import dkim  # type: ignore[import-untyped]  # dkimpy ships without annotations.
import dns.flags
import dns.message
import dns.rrset
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)
from pydantic import ValidationError

from qureddy.core.email import EmailReceipt
from qureddy.output.cbom import build_cbom_payload
from qureddy.scanners.common.dns_resolver import LoopbackResolver
from qureddy.scanners.email.eml import parse_message
from qureddy.scanners.email.report import import_email
from qureddy.scanners.email.signing_dns import SigningDNS

if TYPE_CHECKING:
    from qureddy.core.email import MailDelivery


def _spki(key: rsa.RSAPrivateKey) -> bytes:
    return key.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)


def _publish(server: socket.socket, owner: str, public: bytes) -> None:
    """Serve the fresh public key for one exact TXT question on loopback."""
    packet, peer = server.recvfrom(4096)
    query = dns.message.from_wire(packet)
    assert query.question[0].name.to_text() == owner
    response = dns.message.make_response(query)
    response.flags |= dns.flags.AA
    key = b64encode(public).decode("ascii")
    txt = f'"v=DKIM1; k=rsa; p={key[:200]}" "{key[200:]}"'
    response.answer.append(dns.rrset.from_text(owner, 0, "IN", "TXT", txt))
    server.sendto(response.to_wire(), peer)


def _delivery(key: rsa.RSAPrivateKey, selector: str) -> MailDelivery:
    message = EmailMessage(policy=SMTP)
    message["From"] = "sender@mail.test"
    message["Date"] = formatdate(usegmt=True)
    message["Message-ID"] = make_msgid(domain="mail.test")
    message.set_content(f"Testing {selector} with a new message")
    raw = message.as_bytes()
    pem = key.private_bytes(Encoding.PEM, PrivateFormat.TraditionalOpenSSL, NoEncryption())
    signed = dkim.sign(raw, selector.encode(), b"mail.test", pem) + raw
    with socket.socket(type=socket.SOCK_DGRAM) as server, ThreadPoolExecutor(1) as worker:
        server.bind(("127.0.0.1", 0))
        server.settimeout(3)
        profile = SigningDNS(LoopbackResolver("mail.test", server.getsockname()[1]))
        published = worker.submit(_publish, server, f"{selector}._domainkey.mail.test.", _spki(key))
        delivery = parse_message(signed, profile=profile).local
        published.result(timeout=3)
    assert delivery
    assert delivery.signatures[0].verified
    return delivery


@pytest.mark.parametrize("reverse", [False, True])
@pytest.mark.parametrize("conflict", ["bits", "algorithm"])
def test_batch_rejects_conflicting_key_metadata(
    tmp_path: Path, reverse: bool, conflict: str
) -> None:
    """Each pass verifies first. Only the saved verifier's reported metadata disagrees."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    first, second = (_delivery(key, s).model_dump(mode="json") for s in ("one", "two"))
    if conflict == "bits":
        second["dkim"][0]["public_key"]["bits"] = 1024
    else:
        # Equal reported sizes isolate the key type comparison.
        first["dkim"][0]["public_key"]["bits"] = 256
        second["dkim"][0]["public_key"].update(algorithm="Ed25519", bits=256)
        second["dkim"][0]["signature_algorithm"] = "ed25519-sha256"
    path = tmp_path / "batch.json"
    path.write_text(json.dumps({"deliveries": [second, first] if reverse else [first, second]}))
    with pytest.raises(ValidationError, match="inconsistent metadata for the same public key"):
        import_email(None, path)


def test_shared_and_rotated_selectors_preserve_key_inventory(tmp_path: Path) -> None:
    """Three deliveries retain three signatures while two selectors share one key."""
    shared = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rotated = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rows = (_delivery(shared, "one"), _delivery(shared, "two"), _delivery(rotated, "two"))
    path = tmp_path / "batch.json"
    path.write_text(EmailReceipt(deliveries=rows).model_dump_json())
    result = import_email(None, path)
    findings = [f for f in result.findings if f.rule_id == "email.dkim.signature"]
    assert len({f.id for f in findings}) == len({f.asset_id for f in findings}) == 3
    refs = [c["bom-ref"] for c in build_cbom_payload(result)["components"]]
    expected = [f"crypto/key/dkim-{sha256(_spki(key)).hexdigest()}" for key in (shared, rotated)]
    assert sorted(ref for ref in refs if ref.startswith("crypto/key/dkim-")) == sorted(expected)


def test_signature_digest_is_unique_only_within_a_delivery() -> None:
    """A copy of the same signed mail can appear in a separate delivery run."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    row = _delivery(key, "one").model_dump()
    copy = {**row, "run_id": uuid4().hex}
    receipt = EmailReceipt.model_validate({"deliveries": [row, copy]})
    assert len(receipt.messages) == 2
    with pytest.raises(ValidationError, match="duplicate signature digest"):
        EmailReceipt.model_validate({"local": {**row, "dkim": row["dkim"] * 2}})
