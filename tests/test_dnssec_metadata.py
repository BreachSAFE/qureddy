# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Saved DNSSEC records expose typed inventory and capture-time context only."""

from __future__ import annotations

from base64 import b64encode
from datetime import UTC, datetime

import pytest
from pydantic import TypeAdapter, ValidationError

from qureddy.core.dns import DNSRecord
from qureddy.core.dnssec import DNSSECDetail, dnssec_metadata

# RFC 4034 §5.4 supplies a public RSA DNSKEY and its matching DS key tag.
_PUBLIC = (
    "AQOeiiR0GOMYkDshWoSKz9XzfwJr1AYtsmx3TGkJaNXVbfi/2pHm822aJ5iI9BMzNXxeYCmZ"
    "DRD99WYwYqUSdjMmmAphXdvxegXd/M5+X7OrzKBaMbCVdFLUUh6DhweJBjEVv5f2wwjM9Xzc"
    "nOf+EPbtG9DMBmADjFDc2w/rljwvFw=="
)
_DIGEST = "2BB183AF5F22588179A53B0A98631FAD1A292118"
_CAPTURE = "2026-12-25T00:00:00Z"


def _record(kind: str, *values: str, when: str = _CAPTURE) -> DNSRecord:
    return DNSRecord.model_validate(
        {
            "name": "dskey.example.com",
            "rrtype": kind,
            "observed_at": when,
            "source": "fixture",
            "status": "answer" if values else "nodata",
            "values": values,
        }
    )


def test_rfc4034_key_and_ds_metadata_preserve_tag_without_material() -> None:
    (key,) = dnssec_metadata(_record("DNSKEY", f"256 3 5 {_PUBLIC}"))
    (ds,) = dnssec_metadata(_record("DS", f"60485 5 1 {_DIGEST}"))
    assert key.rrtype == "DNSKEY"
    assert ds.rrtype == "DS"
    assert key.key_tag == ds.key_tag == 60485
    assert key.algorithm == ds.algorithm == 5
    assert key.algorithm_name == ds.algorithm_name == "RSASHA1"
    assert key.key_bits == 1024
    assert (ds.digest_type, ds.digest_name, ds.digest_bytes) == (1, "SHA-1", 20)
    for item in (key, ds):
        report = item.model_dump_json()
        assert _PUBLIC not in report + item.display()
        assert _DIGEST not in (report + item.display()).upper()
        assert TypeAdapter(DNSSECDetail).validate_json(report) == item


def test_fixed_key_widths_and_numeric_algorithm_registry() -> None:
    # Fixed-width placeholder octets exercise encoding lengths, never verification.
    sizes = {13: 64, 14: 96, 15: 32, 16: 57, 18: 1312, 19: 1312, 23: 64}
    values = [f"257 3 {alg} {b64encode(bytes(size)).decode()}" for alg, size in sizes.items()]
    items = dnssec_metadata(_record("DNSKEY", *values))
    assert items == dnssec_metadata(_record("DNSKEY", *reversed(values)))
    fields = {v.algorithm: v for v in items if v.rrtype == "DNSKEY"}
    assert (fields[13].key_bits, fields[14].key_bits) == (256, 384)
    assert [fields[n].algorithm_name for n in (15, 16, 18, 19, 23)] == [
        "ED25519",
        "ED448",
        "MLDSA44",
        "MTLMLDSA44",
        "ECC-GOST12",
    ]


@pytest.mark.parametrize(
    ("seconds", "expected"),
    [(-11, "before_inception"), (-10, "within_window"), (10, "within_window"), (11, "expired")],
)
def test_signature_window_uses_serial_time_at_capture(seconds: int, expected: str) -> None:
    # Neither a real zone nor the local clock can reliably exercise the 2106 wire wrap.
    observed = datetime.fromtimestamp(2**32 + seconds, UTC).isoformat()
    sig = b64encode(bytes(64)).decode()
    value = f"MX 15 3 300 10 4294967286 1234 private.example.com. {sig}"
    (item,) = dnssec_metadata(_record("RRSIG", value, when=observed))
    assert item.rrtype == "RRSIG"
    assert item.type_covered == "MX"
    assert item.time_state == expected
    assert item.inception == datetime.fromtimestamp(2**32 - 10, UTC)
    assert item.expiration == datetime.fromtimestamp(2**32 + 10, UTC)
    exported = item.display() + item.model_dump_json()
    assert "private" not in exported
    assert sig not in exported


def test_metadata_ignores_negative_answers_and_non_dnssec_records() -> None:
    assert dnssec_metadata(_record("DS")) == ()
    assert dnssec_metadata(_record("TXT", "private")) == ()


def test_metadata_errors_omit_invalid_input() -> None:
    for kind, value in (
        ("DNSKEY", "256 3 8 AQ=="),
        ("DNSKEY", "256 3 15 AQ=="),
        ("DNSKEY", f"256 2 5 {_PUBLIC}"),
        ("DS", "1 8 2 aa"),
        ("DS", "1 8 6 aa"),
        ("RRSIG", "A 13 3 3600 10 1 45 private.example.com. AQ=="),
        ("RRSIG", "private"),
    ):
        with pytest.raises(ValueError, match="invalid DNSSEC record data") as caught:
            dnssec_metadata(_record(kind, value))
        assert "private" not in str(caught.value)
        assert value not in str(caught.value)


def test_replayed_metadata_cannot_inject_an_algorithm_name() -> None:
    (item,) = dnssec_metadata(_record("DS", f"60485 5 1 {_DIGEST}"))
    with pytest.raises(ValidationError):
        TypeAdapter(DNSSECDetail).validate_python(
            {**item.model_dump(), "algorithm_name": "private"}
        )


def test_rsa_size_measures_modulus_without_including_exponent_or_padding() -> None:
    # RFC 3110 §2 permits a short or extended exponent length. Keep the modulus
    # width off the byte boundary to catch accidental byte-count estimates.
    modulus = b"\x7f" + b"\xff" * 255
    prefixes = (b"\x03\x01\x00\x01", b"\x00\x01\x00" + b"\x01" * 256)
    values = [f"256 3 8 {b64encode(prefix + modulus).decode()}" for prefix in prefixes]
    rows = dnssec_metadata(_record("DNSKEY", *values))
    assert [key.key_bits for key in rows if key.rrtype == "DNSKEY"] == [2047, 2047]
