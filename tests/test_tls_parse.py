# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Tests for the OpenSSL output parser. Real captures + boundary cases."""

from __future__ import annotations

from pathlib import Path

from qureddy.core.models import FailureCategory
from qureddy.scanners.tls.parse import parse_brief_output

FIXTURES = Path(__file__).parent / "fixtures" / "openssl"
HYBRID = "X25519MLKEM768"
CLASSICAL = "X25519"


def _load(name: str) -> str:
    raw = (FIXTURES / name).read_text(encoding="utf-8")
    return "\n".join(line for line in raw.splitlines() if not line.lstrip().startswith("#"))


class TestRealHybridCapture:
    """Pinned-baseline replay derived from a live pq.cloudflareresearch.com capture."""

    def test_negotiated_line_is_recognized(self) -> None:
        result = parse_brief_output(
            _load("brief_hybrid_pq_cloudflare.txt"),
            expected_group=HYBRID,
        )
        assert result.negotiated_group == HYBRID
        assert result.failure_category is None

    def test_protocol_and_cipher_extracted(self) -> None:
        result = parse_brief_output(
            _load("brief_hybrid_pq_cloudflare.txt"),
            expected_group=HYBRID,
        )
        assert result.protocol_version == "TLSv1.3"
        assert result.cipher_suite == "TLS_AES_256_GCM_SHA384"


class TestRealClassicalCapture:
    """Pinned-baseline replay derived from a live example.com capture."""

    def test_classical_x25519_recognized_via_peer_temp_key(self) -> None:
        result = parse_brief_output(
            _load("brief_classical_example_com.txt"),
            expected_group=CLASSICAL,
        )
        assert result.negotiated_group == CLASSICAL
        assert result.failure_category is None
        assert result.protocol_version == "TLSv1.3"

    def test_live_certificate_verify_signature_and_hash_are_captured(self) -> None:
        result = parse_brief_output(
            _load("brief_classical_example_com.txt"),
            expected_group=CLASSICAL,
        )

        assert result.handshake_signature == "ecdsa_secp256r1_sha256"
        assert result.handshake_hash == "SHA256"

    def test_ephemeral_key_size_is_captured(self) -> None:
        result = parse_brief_output(
            _load("brief_classical_example_com.txt"),
            expected_group=CLASSICAL,
        )

        assert result.key_bits == 253


class TestUnexpectedGroupGate:
    """Probe asked for hybrid; server returned classical."""

    def test_classical_response_to_hybrid_request_flags_unexpected(self) -> None:
        result = parse_brief_output(
            _load("brief_classical_pq_cloudflare.txt"),
            expected_group=HYBRID,
        )
        assert result.failure_category is FailureCategory.UNEXPECTED_GROUP
        assert result.negotiated_group == CLASSICAL
        assert any(HYBRID in note for note in result.notes)


class TestClientHelloRejection:
    """ClientHello-only mention must not satisfy the negotiation gate."""

    def test_clienthello_only_hybrid_returns_parse_no_group(self) -> None:
        result = parse_brief_output(
            _load("clienthello_only_hybrid.txt"),
            expected_group=HYBRID,
        )
        assert result.negotiated_group is None
        assert result.failure_category is FailureCategory.PARSE_NO_GROUP
        assert any("ClientHello" in note for note in result.notes)


class TestParseNoGroup:
    """Successful handshake with no group line → PARSE_NO_GROUP."""

    def test_handshake_without_group_line(self) -> None:
        result = parse_brief_output(
            _load("parse_no_group.txt"),
            expected_group=HYBRID,
        )
        assert result.negotiated_group is None
        assert result.failure_category is FailureCategory.PARSE_NO_GROUP


class TestIndependentCipherSuiteAxis:
    """A ciphersuite probe does not require a forced group to parse."""

    def test_tls13_cipher_suite_is_parseable_without_group_evidence(self) -> None:
        result = parse_brief_output(
            "Protocol version: TLSv1.3\nCiphersuite: TLS_AES_128_GCM_SHA256\n",
            expected_group=None,
        )
        assert result.protocol_version == "TLSv1.3"
        assert result.cipher_suite == "TLS_AES_128_GCM_SHA256"
        assert result.negotiated_group is None
        assert result.failure_category is None


class TestParseAmbiguous:
    """Conflicting Negotiated vs Peer Temp Key → PARSE_AMBIGUOUS."""

    def test_conflicting_evidence_returns_ambiguous(self) -> None:
        result = parse_brief_output(
            _load("ambiguous_conflict.txt"),
            expected_group=HYBRID,
        )
        assert result.negotiated_group is None
        assert result.failure_category is FailureCategory.PARSE_AMBIGUOUS


class TestServerTempKeyFallback:
    """Older OpenSSL `Server Temp Key:` form is still accepted."""

    def test_server_temp_key_form_recognized(self) -> None:
        stdout = (
            "Protocol version: TLSv1.3\n"
            "Ciphersuite: TLS_AES_128_GCM_SHA256\n"
            "Server Temp Key: X25519, 253 bits\n"
        )
        result = parse_brief_output(stdout, expected_group=CLASSICAL)
        assert result.negotiated_group == CLASSICAL
        assert result.failure_category is None
        assert result.key_bits == 253


class TestNistTempKeyForms:
    """OpenSSL's ECDH-prefixed NIST output remains exact and lossless."""

    def test_nist_curve_names_and_sizes(self) -> None:
        for wire_name, canonical, bits in (
            ("prime256v1", "secp256r1", 256),
            ("secp384r1", "secp384r1", 384),
            ("secp521r1", "secp521r1", 521),
        ):
            stdout = f"Peer Temp Key: ECDH, {wire_name}, {bits} bits\n"
            result = parse_brief_output(stdout, expected_group=canonical)
            assert result.negotiated_group == canonical
            assert result.key_bits == bits
            assert result.failure_category is None

    def test_common_p_curve_aliases_are_canonicalized(self) -> None:
        for wire_name, canonical, bits in (
            ("P-256", "secp256r1", 256),
            ("P-384", "secp384r1", 384),
            ("P-521", "secp521r1", 521),
        ):
            stdout = f"Peer Temp Key: ECDH, {wire_name}, {bits} bits\n"
            result = parse_brief_output(stdout, expected_group=canonical)
            assert result.negotiated_group == canonical
            assert result.key_bits == bits
            assert result.failure_category is None

    def test_trailing_text_does_not_count_as_server_key_evidence(self) -> None:
        result = parse_brief_output(
            "Peer Temp Key: ECDH, prime256v1, 256 bits unexpected\n",
            expected_group="secp256r1",
        )

        assert result.failure_category is FailureCategory.PARSE_NO_GROUP


class TestMissingHandshakeDetails:
    """Missing optional OpenSSL lines stay unknown without inventing values."""

    def test_hybrid_capture_without_temp_key_line_has_no_key_size(self) -> None:
        result = parse_brief_output(
            _load("brief_hybrid_pq_cloudflare.txt"),
            expected_group=HYBRID,
        )

        assert result.key_bits is None

    def test_invalid_key_sizes_stay_unknown(self) -> None:
        for bits in ("0", "99999999"):
            output = f"Protocol version: TLSv1.3\nPeer Temp Key: X25519, {bits} bits\n"

            result = parse_brief_output(output, expected_group=CLASSICAL)

            assert result.key_bits is None


class TestBoundaryEmptyAndWhitespace:
    """Empty / whitespace input must not crash; PARSE_NO_GROUP is the verdict."""

    def test_empty_stdout(self) -> None:
        result = parse_brief_output("", expected_group=HYBRID)
        assert result.failure_category is FailureCategory.PARSE_NO_GROUP

    def test_whitespace_only_stdout(self) -> None:
        result = parse_brief_output("   \n\t\n", expected_group=HYBRID)
        assert result.failure_category is FailureCategory.PARSE_NO_GROUP


class TestBoundaryRegexAnchoring:
    """Comment-style lines must not satisfy the group regex."""

    def test_group_inside_comment_line_is_ignored(self) -> None:
        stdout = (
            "# TODO: confirm X25519MLKEM768 in a future probe\n"
            "Protocol version: TLSv1.3\n"
            "Ciphersuite: TLS_AES_128_GCM_SHA256\n"
            "Peer Temp Key: X25519, 253 bits\n"
        )
        result = parse_brief_output(stdout, expected_group=CLASSICAL)
        assert result.negotiated_group == CLASSICAL
        assert result.failure_category is None


class TestBoundaryReplacementChars:
    """U+FFFD characters must not crash or accidentally satisfy a regex."""

    def test_replacement_chars_yield_parse_no_group(self) -> None:
        stdout = "Protocol version: TLSv1.3\nPeer Temp Key: ��, 0 bits\n"
        result = parse_brief_output(stdout, expected_group=HYBRID)
        assert result.failure_category is FailureCategory.PARSE_NO_GROUP
