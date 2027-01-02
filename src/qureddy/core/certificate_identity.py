# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Validate a single public X.509 occurrence at the ScanResult boundary."""

from __future__ import annotations

import base64
import hashlib
import re
from ipaddress import ip_address

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from qureddy.core.crypto_oids import certificate_algorithm_matches
from qureddy.core.signatures import classify_pqc_signature
from qureddy.core.target_models import is_ip_literal

# RFC 7468 §5. The evidence field holds exactly one certificate, never a PEM bundle.
_CERTIFICATE = re.compile(
    r"-----BEGIN CERTIFICATE-----\r?\n([A-Za-z0-9+/=\r\n]+)\r?\n-----END CERTIFICATE-----\r?\n?"
)


def parse_public_certificate(pem: str) -> x509.Certificate:
    """Reject extra blocks, trailing DER and invalid X.509 without disclosing the input."""
    match = _CERTIFICATE.fullmatch(pem)
    if match is None:
        raise ValueError("expected one public CERTIFICATE block")
    try:
        body = "".join(match[1].splitlines())
        der = base64.b64decode(body, validate=True)
        if base64.b64encode(der).decode("ascii") != body:
            raise ValueError("invalid certificate encoding")
        return x509.load_der_x509_certificate(der)
    except ValueError, OverflowError, x509.InvalidVersion:
        raise ValueError("invalid public certificate") from None


def _matches_dns(names: x509.SubjectAlternativeName, host: str) -> bool:
    """Only a whole leftmost label can match a wildcard."""
    dns = {name.lower() for name in names.get_values_for_type(x509.DNSName) if name.isascii()}
    _, dot, suffix = host.partition(".")
    return host in dns or bool(dot and f"*.{suffix}" in dns)


def matches_san(pem: str, reference: str) -> bool | None:
    """RFC 9525 sections 6.3 and 6.4. Targets use validated ASCII DNS labels or an IP."""
    try:
        names = (
            parse_public_certificate(pem)
            .extensions.get_extension_for_class(x509.SubjectAlternativeName)
            .value
        )
        if is_ip_literal(reference):
            return ip_address(reference) in names.get_values_for_type(x509.IPAddress)
        return _matches_dns(names, reference.lower())
    except x509.ExtensionNotFound:
        return False
    except (
        ValueError,
        OverflowError,
        UnsupportedAlgorithm,
        x509.DuplicateExtension,
        x509.UnsupportedGeneralNameType,
    ):
        return None


def _extension[T: x509.ExtensionType](
    extensions: x509.Extensions, kind: type[T]
) -> x509.Extension[T] | None:
    """Absence is meaningful. Other decoding failures belong to the whole observation."""
    try:
        return extensions.get_extension_for_class(kind)
    except x509.ExtensionNotFound:
        return None


def _usage_names(bits: x509.KeyUsage) -> tuple[str, ...]:
    """Use RFC 5280 §4.2.1.3 bit names and avoid undefined direction accessors."""
    enabled = {
        "digitalSignature": bits.digital_signature,
        "nonRepudiation": bits.content_commitment,
        "keyEncipherment": bits.key_encipherment,
        "dataEncipherment": bits.data_encipherment,
        "keyAgreement": bits.key_agreement,
        "keyCertSign": bits.key_cert_sign,
        "cRLSign": bits.crl_sign,
        "encipherOnly": bits.key_agreement and bits.encipher_only,
        "decipherOnly": bits.key_agreement and bits.decipher_only,
    }
    return tuple(name for name, present in enabled.items() if present)


def _signature_hash(parsed: x509.Certificate) -> str | None:
    """Read the digest from issuer signature parameters, including RSASSA-PSS."""
    try:
        digest = parsed.signature_hash_algorithm
    except UnsupportedAlgorithm, ValueError:
        return None
    return digest.name if digest else None


def _basic_constraints(extensions: x509.Extensions) -> dict[str, object]:
    """Keep an absent constraint distinct from an explicit end entity."""
    basic = _extension(extensions, x509.BasicConstraints)
    return {
        "is_ca": basic.value.ca if basic else None,
        "basic_constraints_critical": basic.critical if basic else None,
        "path_length_constraint": basic.value.path_length if basic else None,
    }


def _san_label(name: x509.GeneralName) -> str:
    """Keep a SAN's type visible without inventing a subject distinguished name."""
    if isinstance(name, x509.DNSName):
        return f"DNS:{name.value}"
    if isinstance(name, x509.DirectoryName):
        return f"DirectoryName:{name.value.rfc4514_string()}"
    if isinstance(name, x509.OtherName):
        return f"OtherName:{name.type_id.dotted_string}:{name.value.hex()}"
    return f"{type(name).__name__}:{name.value}"


def _critical_san_identity(extensions: x509.Extensions) -> str | None:
    """Label a subjectless certificate with its first populated critical SAN."""
    san = _extension(extensions, x509.SubjectAlternativeName)
    if san is None or not san.critical:
        return None
    return next((_san_label(name) for name in san.value if name.value), None)


def _extensions(parsed: x509.Certificate) -> dict[str, object]:
    """Keep an unreadable extension set distinct from absent extensions."""
    try:
        extensions = parsed.extensions
        ku = _extension(extensions, x509.KeyUsage)
        eku = _extension(extensions, x509.ExtendedKeyUsage)
        authority = _extension(extensions, x509.AuthorityKeyIdentifier)
        identifier = authority.value.key_identifier if authority else None
        return {
            "usage_readable": True,
            "san_identity": None if parsed.subject else _critical_san_identity(extensions),
            "authority_key_identifier": identifier.hex(":").upper() if identifier else None,
            "key_usage": _usage_names(ku.value) if ku else None,
            "extended_key_usage": tuple(x.dotted_string for x in eku.value) if eku else None,
            **_basic_constraints(extensions),
        }
    except (
        ValueError,
        OverflowError,
        TypeError,
        UnsupportedAlgorithm,
        x509.DuplicateExtension,
        x509.InvalidVersion,
        x509.UnsupportedGeneralNameType,
    ):
        return {
            "usage_readable": False,
            "san_identity": None,
            "authority_key_identifier": None,
            "key_usage": None,
            "extended_key_usage": None,
            "is_ca": None,
            "basic_constraints_critical": None,
            "path_length_constraint": None,
        }


def _check_algorithms(parsed: x509.Certificate, values: dict[str, object]) -> None:
    """Check reported names against known OIDs without deriving issuer strength from the key."""
    signature = str(values.get("signature_algorithm", ""))
    algorithm = values.get("public_key_algorithm")
    signature_oid = parsed.signature_algorithm_oid.dotted_string
    key_oid = parsed.public_key_algorithm_oid.dotted_string
    if signature != "UNKNOWN" and not certificate_algorithm_matches(signature, signature_oid):
        raise ValueError("issuer signature differs from certificate")
    if isinstance(algorithm, str) and not certificate_algorithm_matches(algorithm, key_oid):
        raise ValueError("subject algorithm differs from certificate")
    if values.get("is_post_quantum_signature") != bool(classify_pqc_signature(signature_oid)):
        raise ValueError("signature classification differs from certificate")


def _check_identity(parsed: x509.Certificate, values: dict[str, object]) -> None:
    """Compare OpenSSL's hex serial and UTC dates with the exact certificate bytes."""
    serial = str(values.get("serial_number"))
    if not re.fullmatch(r"-?[0-9A-Fa-f]+", serial) or int(serial, 16) != parsed.serial_number:
        raise ValueError("serial number differs from certificate")
    if values.get("not_valid_before") not in (None, parsed.not_valid_before_utc.isoformat()):
        raise ValueError("start date differs from certificate")
    if values.get("not_valid_after") not in (None, parsed.not_valid_after_utc.isoformat()):
        raise ValueError("end date differs from certificate")
    _check_algorithms(parsed, values)
    if values.get("is_self_signed") is True:
        _check_self_signature(parsed)


def _check_self_signature(parsed: x509.Certificate) -> None:
    """Verify a recorded self-signature independently of trust and the current date."""
    if parsed.subject != parsed.issuer:
        raise ValueError("self-signature requires matching subject and issuer")
    try:
        key = parsed.public_key()
        if isinstance(key, rsa.RSAPublicKey):
            # The path verifier rejects SHA-1 by policy even on an observed legacy root.
            params = parsed.signature_algorithm_parameters
            digest = parsed.signature_hash_algorithm
            if not isinstance(params, padding.PKCS1v15 | padding.PSS) or digest is None:
                raise ValueError("inconsistent RSA signature parameters")
            key.verify(parsed.signature, parsed.tbs_certificate_bytes, params, digest)
        else:
            parsed.verify_directly_issued_by(parsed)
    except InvalidSignature, ValueError, TypeError, UnsupportedAlgorithm:
        raise ValueError("unconfirmed self-signature") from None


def _key_fingerprint(parsed: x509.Certificate, reported_bits: object) -> str | None:
    """Validate the reported key size against the same SPKI that supplies the digest."""
    try:
        key = parsed.public_key()
        spki = key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        if hasattr(key, "key_size") and reported_bits not in (None, key.key_size):
            raise ValueError("subject key size differs from certificate")
        return hashlib.sha256(spki).hexdigest()
    except UnsupportedAlgorithm:
        return None


def certificate_fields(values: dict[str, object], pem: str) -> dict[str, object]:
    """Derive public properties once during capture and check them again on strict replay."""
    parsed = parse_public_certificate(pem)
    _check_identity(parsed, values)
    fields = {
        "subject": ", ".join(rdn.rfc4514_string() for rdn in parsed.subject.rdns),
        "issuer": ", ".join(rdn.rfc4514_string() for rdn in parsed.issuer.rdns),
        "sha256_fingerprint": parsed.fingerprint(hashes.SHA256()).hex(),
        "public_key_oid": parsed.public_key_algorithm_oid.dotted_string,
        "signature_hash": _signature_hash(parsed),
        **_extensions(parsed),
    }
    fields["public_key_sha256"] = _key_fingerprint(parsed, values.get("public_key_bits"))
    for field, expected in fields.items():
        value = values.get(field, expected)
        if isinstance(value, list):
            value = tuple(value)
        if type(value) is not type(expected) or value != expected:
            raise ValueError(f"{field} differs from certificate")
    return {**values, **fields, "pem": parsed.public_bytes(Encoding.PEM).decode("ascii").rstrip()}
