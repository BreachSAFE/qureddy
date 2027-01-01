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


def test_vendor_ids_are_kept_as_the_responder_sent_them() -> None:
    """RFC 7296 section 3.12: each payload body names software or a capability."""
    response = parse_ike_scan_output(
        IKEMode.IKEV1_MAIN,
        text=(
            "lab\tMain Mode Handshake returned\n"
            "\tHDR=(CKY-R=0123456789abcdef)\n"
            "\tSA=(Enc=3DES Hash=SHA1 Group=2:modp1024 Auth=PSK)\n"
            "\tVID=09002689dfd6b712 (XAUTH)\n"
            "\tVID=AFCAD71368A1F1C96B8696FC77570100 (Dead Peer Detection v1.0)\n"
            "\tVID=09002689dfd6b712 (XAUTH)\n"
        ),
    )

    assert response.status is IKEParseStatus.RESPONDED
    assert response.vendor_ids == ("09002689dfd6b712", "afcad71368a1f1c96b8696fc77570100")


def test_a_reply_without_vendor_ids_reports_none() -> None:
    response = parse_ike_scan_output(
        IKEMode.IKEV1_MAIN,
        text="lab\tMain Mode Handshake returned\n\tSA=(Enc=3DES Hash=SHA1 Group=2:modp1024)",
    )

    assert response.vendor_ids == ()


def test_the_catalog_names_a_vendor_id_by_prefix() -> None:
    """RFC 3706 appends two version octets to the value the catalog publishes."""
    from qureddy.core.crypto_catalog.builtin import builtin_catalog  # noqa: PLC0415

    catalog = builtin_catalog()
    named = catalog.resolve_vendor_id("AFCAD71368A1F1C96B8696FC77570100")

    assert named is not None
    assert (named.id, named.source_refs[0].source_id) == ("ietf.dpd", "rfc3706")
    assert catalog.resolve_vendor_id("09002689dfd6b712") is None


# Vendor ID values under test. The first is published for FortiGate by two
# pinned sources, so the catalog names it. The second is the sample body in
# tests/test_ike_native.py: both pinned sources omit it, so its origin is
# unattributed here and a scan reports it as raw hex.
_FORTIGATE_PUBLISHED = "1d6e178f6c2c0be284985465450fe9d4"
_UNATTRIBUTED_SAMPLE = "8299031757a36082c6a621de00000000"
_VENDOR_ID_CASES = (
    (_FORTIGATE_PUBLISHED, "fortinet.fortigate"),
    (_UNATTRIBUTED_SAMPLE, None),
)


def _main_mode_reply(*vendor_ids: str) -> str:
    lines = "".join(f"\tVID={value}\n" for value in vendor_ids)
    return (
        "lab\tMain Mode Handshake returned\n"
        "\tHDR=(CKY-R=0123456789abcdef)\n"
        "\tSA=(Enc=AES Hash=SHA2-256 Group=14:modp2048 Auth=PSK)\n" + lines
    )


@pytest.mark.parametrize(("value", "catalog_id"), _VENDOR_ID_CASES)
def test_each_listed_vendor_id_is_kept_and_named_only_when_sourced(
    value: str, catalog_id: str | None
) -> None:
    """Every listed value survives parsing; the catalog names the sourced ones."""
    from qureddy.core.crypto_catalog.builtin import builtin_catalog  # noqa: PLC0415

    response = parse_ike_scan_output(IKEMode.IKEV1_MAIN, text=_main_mode_reply(value.upper()))
    named = builtin_catalog().resolve_vendor_id(value.upper())

    assert response.vendor_ids == (value,)
    assert (named.id if named else None) == catalog_id


def test_the_fortigate_entry_cites_two_pinned_sources() -> None:
    """ike-scan 1.9.5 and strongSwan publish the same sixteen octets."""
    from qureddy.core.crypto_catalog.builtin import builtin_catalog  # noqa: PLC0415

    named = builtin_catalog().resolve_vendor_id(_FORTIGATE_PUBLISHED)

    assert named is not None
    assert named.published_for == "Fortinet: FortiGate IKE implementation"
    assert [ref.source_id for ref in named.source_refs] == [
        "ike-scan-vendor-ids",
        "strongswan-isakmp-vendor",
    ]


def test_one_reply_carrying_both_values_reports_both_in_order() -> None:
    response = parse_ike_scan_output(
        IKEMode.IKEV1_MAIN,
        text=_main_mode_reply(_UNATTRIBUTED_SAMPLE, _FORTIGATE_PUBLISHED),
    )

    assert response.vendor_ids == (_UNATTRIBUTED_SAMPLE, _FORTIGATE_PUBLISHED)


def test_vendor_ids_stay_inside_the_result_model_bounds() -> None:
    """The peer chooses count and length; the parser keeps what Evidence accepts."""
    from qureddy.core.ike_vendor_id import (  # noqa: PLC0415
        MAX_IKE_VENDOR_ID_OCTETS,
        MAX_IKE_VENDOR_IDS,
    )
    from qureddy.scanners.ike.parser import bounded_vendor_ids  # noqa: PLC0415

    longest = "ab" * MAX_IKE_VENDOR_ID_OCTETS
    flood = [f"{number:08x}" for number in range(MAX_IKE_VENDOR_IDS + 5)]

    assert bounded_vendor_ids(["", longest, longest + "ab", "AB12", "ab12"]) == (longest, "ab12")
    assert bounded_vendor_ids(flood) == tuple(flood[:MAX_IKE_VENDOR_IDS])


def test_a_vendor_id_with_a_half_octet_is_left_out() -> None:
    """``VID=`` followed by an odd number of hex digits is not a whole payload body."""
    response = parse_ike_scan_output(IKEMode.IKEV1_MAIN, text=_main_mode_reply("abc"))

    assert response.vendor_ids == ()
