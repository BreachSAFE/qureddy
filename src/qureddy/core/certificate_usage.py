# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Subject algorithm → permitted key usage → compatible extended purpose (#1957).

Check only uses represented by the certificate. The issuer's signature does
not determine the subject key's capabilities or establish a trusted path.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from cryptography.x509.oid import ExtendedKeyUsageOID, PublicKeyAlgorithmOID

from qureddy.core.signatures import classify_pqc_signature

if TYPE_CHECKING:
    from qureddy.core.certificate import CertificateDetails

_SIGN = frozenset({"digitalSignature", "nonRepudiation"})
_SIGNING = _SIGN | {"keyCertSign", "cRLSign"}
_ENCRYPT = frozenset({"keyEncipherment", "dataEncipherment"})
_AGREE = frozenset({"keyAgreement", "encipherOnly", "decipherOnly"})
_EDDSA = {PublicKeyAlgorithmOID.ED25519.dotted_string, PublicKeyAlgorithmOID.ED448.dotted_string}
ML_KEM_LEVELS = {
    "2.16.840.1.101.3.4.4.1": 1,  # ML-KEM-512, RFC 9935 §2
    PublicKeyAlgorithmOID.ML_KEM_768.dotted_string: 3,
    PublicKeyAlgorithmOID.ML_KEM_1024.dotted_string: 5,
}
# RFCs 3279, 4055, 5480, 8813 and 9295 constrain the subject algorithm.
_ALLOWED = {
    PublicKeyAlgorithmOID.RSAES_PKCS1_v1_5.dotted_string: _SIGNING | _ENCRYPT,
    PublicKeyAlgorithmOID.RSASSA_PSS.dotted_string: _SIGNING,
    "1.2.840.113549.1.1.7": _ENCRYPT,  # id-RSAES-OAEP
    PublicKeyAlgorithmOID.EC_PUBLIC_KEY.dotted_string: _SIGNING | _AGREE,
    PublicKeyAlgorithmOID.DSA.dotted_string: _SIGNING,
    PublicKeyAlgorithmOID.X25519.dotted_string: _AGREE,
    PublicKeyAlgorithmOID.X448.dotted_string: _AGREE,
    "1.3.132.1.12": _AGREE,  # id-ecDH
    "1.3.132.1.13": _AGREE,  # id-ecMQV
    "1.2.840.10046.2.1": _AGREE,  # dhpublicnumber
}
# RFC 5280 §4.2.1.12 permits any common purpose, even when others do not match.
_EKU_BITS = {
    ExtendedKeyUsageOID.SERVER_AUTH.dotted_string: {
        "digitalSignature",
        "keyAgreement",
        "keyEncipherment",
    },
    ExtendedKeyUsageOID.CLIENT_AUTH.dotted_string: {"digitalSignature", "keyAgreement"},
    ExtendedKeyUsageOID.CODE_SIGNING.dotted_string: {"digitalSignature"},
    ExtendedKeyUsageOID.EMAIL_PROTECTION.dotted_string: _SIGN | {"keyAgreement", "keyEncipherment"},
    ExtendedKeyUsageOID.TIME_STAMPING.dotted_string: _SIGN,
    ExtendedKeyUsageOID.OCSP_SIGNING.dotted_string: _SIGN,
}


def _permitted(oid: str) -> frozenset[str]:
    """RFC 9881 §5 and RFC 9909 §6 restrict signature keys. RFC 9935 §5 restricts KEMs."""
    if oid in ML_KEM_LEVELS:
        return frozenset({"keyEncipherment"})
    if oid in _EDDSA or classify_pqc_signature(oid):
        return _SIGNING
    return _ALLOWED.get(oid, frozenset())


def _ca_conflict(cert: CertificateDetails, bits: frozenset[str]) -> str | None:
    """Check issuer permissions under RFC 5280 §4.2.1.9 and RFC 9295 §3."""
    if "keyCertSign" in bits:
        if cert.is_ca is not True:
            return "keyCertSign requires Basic Constraints CA=true."
        if cert.basic_constraints_critical is False:
            return "A certificate-signing CA requires critical Basic Constraints."
    if cert.path_length_constraint is not None and (not cert.is_ca or "keyCertSign" not in bits):
        return "pathLenConstraint requires a CA permitted to sign certificates."
    if cert.is_ca and cert.public_key_oid in _EDDSA and bits and "keyCertSign" not in bits:
        return "An EdDSA CA with keyUsage requires keyCertSign."
    return None


def _conflict(cert: CertificateDetails, bits: frozenset[str]) -> str | None:
    """Reject empty extensions and mutually exclusive directions (RFC 5280 §4.2.1.3)."""
    if cert.key_usage == ():
        return "The keyUsage extension has no asserted bits."
    if cert.extended_key_usage == ():
        return "The extendedKeyUsage extension is empty."
    if bits & {"encipherOnly", "decipherOnly"} and "keyAgreement" not in bits:
        return "A key agreement direction requires keyAgreement."
    if {"encipherOnly", "decipherOnly"} <= bits:
        return "The two key agreement directions conflict."
    pss = cert.public_key_oid == PublicKeyAlgorithmOID.RSASSA_PSS.dotted_string
    if pss and bits and not cert.is_ca and not bits & _SIGN:
        return "An RSA-PSS end entity requires digitalSignature or nonRepudiation."
    return _ca_conflict(cert, bits)


def _purpose(oid: str, bits: frozenset[str]) -> str:
    """Describe the effective role, keeping KEM encapsulation distinct from signing."""
    if oid in ML_KEM_LEVELS:
        return "Key encapsulation"
    if "keyCertSign" in bits or bits == {"cRLSign"}:
        return "Certificate signing" if "keyCertSign" in bits else "CRL signing"
    if bits & _AGREE:
        return "Signing or key agreement" if bits & _SIGNING else "Key agreement"
    if bits & _ENCRYPT:
        if bits & _SIGNING:
            return "Signing or encryption"
        return "Key transport" if bits == {"keyEncipherment"} else "Encryption"
    return "Signing" if bits & _SIGNING else "Unknown"


def _extended(cert: CertificateDetails, oid: str, bits: frozenset[str]) -> tuple[str, str, str]:
    """Unknown private EKUs cannot prove an incompatibility or earn usage credit."""
    purpose = _purpose(oid, bits)
    eku = cert.extended_key_usage
    if not eku or ExtendedKeyUsageOID.ANY_EXTENDED_KEY_USAGE.dotted_string in eku:
        detail = "No keyUsage restriction." if cert.key_usage is None else "Compatible key usage."
        return purpose, "pass", detail
    if "keyCertSign" in bits:
        return purpose, "unknown", "CA extended purposes require a certification path."
    compatible = frozenset(bit for name in eku for bit in _EKU_BITS.get(name, ()) if bit in bits)
    if compatible:
        return _purpose(oid, compatible), "pass", "A compatible extended purpose is present."
    if any(name not in _EKU_BITS for name in eku):
        return purpose, "unknown", "Unrecognized extended purpose."
    return purpose, "fail", "No extended purpose matches the permitted subject key uses."


def usage_assessment(cert: CertificateDetails) -> tuple[str, str, str]:
    """Return subject purpose, compatibility and reason from the serialized facts."""
    oid = cert.public_key_oid or ""
    allowed = _permitted(oid)
    # Missing KU permits the algorithm's ordinary uses. It cannot authorize CA signing.
    ordinary = allowed - {"keyCertSign", "cRLSign", "encipherOnly", "decipherOnly"}
    purpose = _purpose(oid, ordinary)
    if not cert.usage_readable:
        return purpose, "unknown", "Certificate usage extensions were not read."
    bits = frozenset(cert.key_usage or ())
    if error := _conflict(cert, bits):
        return purpose, "fail", error
    if not allowed:
        return "Unknown", "unknown", "Unrecognized subject key algorithm."
    if prohibited := bits - allowed:
        return purpose, "fail", f"Subject key cannot use {', '.join(sorted(prohibited))}."
    if cert.is_ca and cert.key_usage is None:
        return purpose, "unknown", "CA signing permission requires explicit keyUsage."
    return _extended(cert, oid, bits if cert.key_usage is not None else ordinary)
