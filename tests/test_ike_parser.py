# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Parser regressions for stock ``ike-scan --multiline`` output."""

from __future__ import annotations

from pathlib import Path

import pytest

from qureddy.scanners.ike.parser import parse_ike_scan_output
from qureddy.scanners.ike.types import IKEMode, IKEParseStatus

_FIXTURES = Path(__file__).parent / "fixtures" / "ike-discovery"


def test_key_exchange_size_never_infers_a_group() -> None:
    """Cover the MODP/ECP payload-size collision from issue #679."""
    response = parse_ike_scan_output(
        IKEMode.IKEV2,
        text="vpn\tIKEv2 SA_INIT Handshake returned\n\tKeyExchange(96 bytes)",
    )

    assert response.dh_groups == ()


def test_identity_requires_every_aggressive_mode_marker() -> None:
    """Reject incomplete pre-authentication identity evidence from issue #680."""
    incomplete = "Handshake returned\nKeyExchange(128 bytes)\nID(Type=ID_USER_FQDN)"

    assert not parse_ike_scan_output(IKEMode.IKEV1_AGGRESSIVE, text=incomplete).identity_exposed


def test_explicit_notify_is_distinct_from_silence() -> None:
    """Preserve the named rejection required by issue #686."""
    notify = (
        "vpn\tNotify message 14 (NO-PROPOSAL-CHOSEN)\n"
        "Ending ike-scan: 0 returned handshake; 1 returned notify"
    )
    silent = "Ending ike-scan: 0 returned handshake; 0 returned notify"

    rejected = parse_ike_scan_output(IKEMode.IKEV2, text=notify)
    no_response = parse_ike_scan_output(IKEMode.IKEV2, text=silent)

    assert rejected.status is IKEParseStatus.REJECTED
    assert rejected.responder_notify == "NO-PROPOSAL-CHOSEN"
    assert no_response.status is IKEParseStatus.NO_RESPONSE


def test_ikev2_underscore_notify_is_an_explicit_rejection() -> None:
    """Preserve ike-scan's IKEv2 registry spelling from issue #715."""
    output = (
        "vpn\tNotify message 14 (NO_PROPOSAL_CHOSEN)\n"
        "Ending ike-scan: 0 returned handshake; 1 returned notify"
    )

    response = parse_ike_scan_output(IKEMode.IKEV2, text=output)

    assert response.status is IKEParseStatus.REJECTED
    assert response.responder_notify == "NO_PROPOSAL_CHOSEN"


def test_named_stateless_error_precedes_zero_spi_binding_failure() -> None:
    """Preserve an explicit IKEv2 error whose responder SPI is allowed to be zero."""
    output = (
        "vpn\tNotify message 14 (NO_PROPOSAL_CHOSEN)\n"
        "\tHDR=(CKY-R=0000000000000000, IKEv2, flags=0x20)\n"
        "Ending ike-scan: 0 returned handshake; 1 returned notify"
    )

    response = parse_ike_scan_output(IKEMode.IKEV2, text=output)

    assert response.status is IKEParseStatus.REJECTED
    assert response.responder_notify == "NO_PROPOSAL_CHOSEN"


def test_ikev2_request_flag_cannot_prove_a_response() -> None:
    """Require RFC 7296's response bit before accepting IKEv2 tool output."""
    output = (
        "vpn\tIKEv2 SA_INIT Handshake returned\n\tHDR=(CKY-R=1234567890abcdef, IKEv2, flags=0x08)"
    )

    response = parse_ike_scan_output(IKEMode.IKEV2, text=output)

    assert response.status is IKEParseStatus.UNBOUND
    request = output.replace(
        "IKEv2 SA_INIT Handshake returned", "Notify message 14 (NO_PROPOSAL_CHOSEN)"
    )
    assert parse_ike_scan_output(IKEMode.IKEV2, text=request).status is IKEParseStatus.UNBOUND
    bound = output.replace("flags=0x08", "flags=0x20")
    assert parse_ike_scan_output(IKEMode.IKEV2, text=bound).status is IKEParseStatus.RESPONDED


def test_zero_ikev2_responder_spi_is_unbound() -> None:
    """Reject an IKEv2 response with an unbound responder SPI."""
    output = "vpn\tIKEv2 SA_INIT Handshake returned\n\tHDR=(SPIr=0000000000000000, flags=0x20)"

    response = parse_ike_scan_output(IKEMode.IKEV2, text=output)

    assert response.status is IKEParseStatus.UNBOUND


@pytest.mark.parametrize(
    ("mode", "fixture_name"),
    [
        (IKEMode.IKEV1_MAIN, "ike_scan_1_9_5_loopback_main.txt"),
        (IKEMode.IKEV1_AGGRESSIVE, "ike_scan_1_9_5_loopback_aggressive.txt"),
        (IKEMode.IKEV2, "ike_scan_1_9_5_loopback_ikev2.txt"),
    ],
)
def test_zero_responder_identity_cannot_prove_a_handshake(mode: IKEMode, fixture_name: str) -> None:
    """Reject ike-scan 1.9.5 loopback self-reflection as unbound evidence (#766)."""
    text = (_FIXTURES / fixture_name).read_text()

    response = parse_ike_scan_output(mode, text=text)

    assert response.status.value == "unbound"
    assert response.encryption == ()
    assert response.prf == ()
    assert response.integrity == ()
    assert response.dh_groups == ()
    assert not response.identity_exposed


@pytest.mark.parametrize(
    ("mode", "banner"),
    [
        (IKEMode.IKEV1_MAIN, "IKEv2 SA_INIT"),
        (IKEMode.IKEV1_MAIN, "Aggressive Mode"),
        (IKEMode.IKEV2, "IKEv2 SA_INIT Handshake returned\nlab\tIKEv2 SA_INIT"),
    ],
)
def test_conflicting_or_repeated_reply_cannot_prove_protocol_support(
    mode: IKEMode, banner: str
) -> None:
    """Prevent a reply from another mode from triggering an erroneous IKEv1 grade."""
    text = f"lab\t{banner} Handshake returned\n\tSA=(Enc=AES Group=14:modp2048)"
    reply = parse_ike_scan_output(mode, text=text)
    assert reply.status is IKEParseStatus.UNBOUND
    assert not reply.encryption
    assert not reply.dh_groups


def test_vendor_id_lengths_keep_wire_order_and_repeated_bodies() -> None:
    """Repeated bodies count toward the payload bound even when the value is identical."""
    response = parse_ike_scan_output(
        IKEMode.IKEV1_MAIN,
        text=(
            "lab\tMain Mode Handshake returned\n"
            "\tHDR=(CKY-R=0123456789abcdef)\n"
            "\tSA=(Enc=3DES Hash=SHA1 Group=2:modp1024 Auth=PSK)\n"
            "\tVID=1234567890abcdef (label A)\n"
            "\tVID=AAAABBBBCCCCDDDDEEEEFFFF11112222 (label B)\n"
            "\tVID=1234567890abcdef (label A)\n"
        ),
    )

    assert response.status is IKEParseStatus.RESPONDED
    assert response.vendor_id_lengths == (8, 16, 8)
    assert "1234567890abcdef" not in repr(response)


def test_a_reply_without_vendor_ids_reports_none() -> None:
    response = parse_ike_scan_output(
        IKEMode.IKEV1_MAIN,
        text="lab\tMain Mode Handshake returned\n\tSA=(Enc=3DES Hash=SHA1 Group=2:modp1024)",
    )

    assert response.vendor_id_lengths == ()


def _main_mode_reply(*vendor_ids: str) -> str:
    lines = "".join(f"\tVID={value}\n" for value in vendor_ids)
    return (
        "lab\tMain Mode Handshake returned\n"
        "\tHDR=(CKY-R=0123456789abcdef)\n"
        "\tSA=(Enc=AES Hash=SHA2-256 Group=14:modp2048 Auth=PSK)\n" + lines
    )


def test_vendor_body_substitution_is_unobservable() -> None:
    """Equal lengths must produce exactly the same response, including hidden fields."""
    first = _main_mode_reply("AA" * 16, "BB" * 16)
    second = _main_mode_reply("CC" * 16, "CC" * 16)
    response = parse_ike_scan_output(IKEMode.IKEV1_MAIN, text=first)

    assert response.vendor_id_lengths == (16, 16)
    assert response == parse_ike_scan_output(IKEMode.IKEV1_MAIN, text=second)


def test_vendor_ids_stay_inside_the_result_model_bounds() -> None:
    """The peer chooses count and length; the parser keeps what Evidence accepts."""
    from qureddy.core.ike_vendor_id import (  # noqa: PLC0415
        MAX_IKE_VENDOR_ID_OCTETS,
        MAX_IKE_VENDOR_IDS,
    )

    longest = "ab" * MAX_IKE_VENDOR_ID_OCTETS
    flood = ["ff"] * (MAX_IKE_VENDOR_IDS + 5)
    text = _main_mode_reply("", longest, longest + "ab", "AB12", "ab12", *flood)
    response = parse_ike_scan_output(IKEMode.IKEV1_MAIN, text=text)

    assert response.vendor_id_lengths == (MAX_IKE_VENDOR_ID_OCTETS, 2, 2) + (1,) * (
        MAX_IKE_VENDOR_IDS - 3
    )


@pytest.mark.parametrize(
    "value",
    ["abc", "ab-z", "ab00!", "a" * 513, "abzz", "0102 ab", "0102 (label", "ff (label VID=aa"],
)
def test_incomplete_vendor_id_body_is_left_out(value: str) -> None:
    """A valid prefix of a malformed field cannot establish a payload length."""
    response = parse_ike_scan_output(IKEMode.IKEV1_MAIN, text=_main_mode_reply(value))

    assert response.vendor_id_lengths == ()


@pytest.mark.parametrize(
    ("fields", "expected"),
    [
        ("VID=0102 (label (v2))", (2,)),
        ("VID=xx VID=aa", (1,)),
        ("VID=ff (outer (label VID=abab text)) VID=1234", (1, 2)),
        ("VID=00 (broken VID=aa\r\nVID=112233", (3,)),
        ("VID=aa (broken)) VID=bbcc", (2,)),
        ("VID=01 (v1) VID=1 VID=01", (1, 1)),
        ("VID=ab " + "(" * 2048 + " VID=00 " + ")" * 2048 + " VID=aaaa", (1, 2)),
    ],
    ids=["nested", "bad-then-good", "embedded", "crlf", "stray-close", "odd", "deep"],
)
def test_vendor_field_boundaries(fields: str, expected: tuple[int, ...]) -> None:
    """Only a field outside a label can start a new observation."""
    response = parse_ike_scan_output(
        IKEMode.IKEV1_MAIN, text="Main Mode Handshake returned\n\t" + fields
    )
    assert response.vendor_id_lengths == expected


def test_vendor_annotations_do_not_join_independent_fields() -> None:
    text = _main_mode_reply("ff (label) VID=0102 (label VID=aa text)", "abc", "ff")
    response = parse_ike_scan_output(IKEMode.IKEV1_MAIN, text=text)
    assert response.vendor_id_lengths == (1, 2, 1)


def test_unbound_reply_discards_vendor_id_lengths() -> None:
    text = _main_mode_reply("aabb").replace("0123456789abcdef", "0000000000000000")
    response = parse_ike_scan_output(IKEMode.IKEV1_MAIN, text=text)
    assert response.status is IKEParseStatus.UNBOUND
    assert response.vendor_id_lengths == ()


def test_vendor_annotation_cannot_create_or_change_protocol_evidence() -> None:
    """Only the non-vendor portion of a reply can supply evidence of negotiation."""
    silent = parse_ike_scan_output(IKEMode.IKEV2, text="VID=0102 (Handshake returned)")
    assert silent.status is IKEParseStatus.NO_RESPONSE
    assert silent.vendor_id_lengths == ()
    response = parse_ike_scan_output(
        IKEMode.IKEV2, text="IKEv2 SA_INIT Handshake returned\nVID=0102 (Encr=AES VID=aa label)"
    )
    assert response.status is IKEParseStatus.RESPONDED
    assert response.vendor_id_lengths == (2,)
    assert response.encryption == ()
    assert response.responder_notify is None


@pytest.mark.parametrize(
    "conflict",
    [
        "flags=0x08",
        "SPIr=0000000000000000",
        "CKY-R=0000000000000000",
        "Handshake returned",
        "Notify=CONFLICT",
    ],
)
def test_vendor_redaction_cannot_upgrade_an_unbound_reply(conflict: str) -> None:
    """A malformed line may contain a disqualifying marker after the vendor field."""
    text = f"IKEv2 SA_INIT Handshake returned VID=0102 {conflict}"
    response = parse_ike_scan_output(IKEMode.IKEV2, text=text)
    assert response.status is IKEParseStatus.UNBOUND
    assert response.vendor_id_lengths == ()
