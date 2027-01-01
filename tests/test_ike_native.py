# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Hermetic tests for the native IKEv2 IKE_SA_INIT pass. Nothing here opens a socket."""

from __future__ import annotations

import struct
import time

import pytest

from qureddy.core.contracts import CollectionFailureKind, ScanSource, SourceKind
from qureddy.core.models import ExternalToolDependency, FailureCategory, ObservationType
from qureddy.core.targets import parse_ike_target
from qureddy.output.cbom import build_cbom_payload
from qureddy.scanners.ike import native, native_adapter, native_sweep
from qureddy.scanners.ike._packet import _payload, _transform
from qureddy.scanners.ike.adapter import IkeProbeResult
from qureddy.scanners.ike.native import NativeProbe
from qureddy.scanners.ike.native_adapter import NativeIkeAdapter, configured_native
from qureddy.scanners.ike.parser import ParsedIKEResponse
from qureddy.scanners.ike.scanner import IKEScanner
from qureddy.scanners.ike.types import IKEMode, IKEParseStatus

_INITIATOR = b"\x11" * 8
_RESPONDER = b"\x22" * 8


def _header(
    first_payload: int,
    body: bytes,
    *,
    initiator: bytes = _INITIATOR,
    responder: bytes = _RESPONDER,
    flags: int = 0x20,
    message_id: int = 0,
) -> bytes:
    return (
        struct.pack(
            "!8s8sBBBBII",
            initiator,
            responder,
            first_payload,
            0x20,
            34,
            flags,
            message_id,
            28 + len(body),
        )
        + body
    )


def _selection(group: int = 19) -> bytes:
    """An SA payload selecting AES-CBC-128, HMAC-SHA2-256 twice, and one group."""
    items = ((1, 12, 128), (2, 5, None), (3, 12, None), (4, group, None))
    transforms = b"".join(
        _transform(i == len(items) - 1, kind, ident, bits)
        for i, (kind, ident, bits) in enumerate(items)
    )
    proposal = struct.pack("!BBHBBBB", 0, 0, 8 + len(transforms), 1, 1, 0, len(items)) + transforms
    return _payload(0, proposal)


def _invalid_ke(group: int) -> bytes:
    return struct.pack("!BBHBBH", 0, 0, 10, 0, 0, 17) + struct.pack("!H", group)


def test_parse_reads_the_selected_suite_from_a_bound_response() -> None:
    probe = native.parse_response(_header(33, _selection()), 19, None, sent_spi=_INITIATOR)

    assert probe.response.status is IKEParseStatus.RESPONDED
    assert probe.responder_spi == _RESPONDER.hex()
    assert probe.response.dh_groups == ((19, "ECP-256"),)
    assert probe.response.encryption == ("AES-CBC-128",)
    assert probe.response.prf == ("HMAC-SHA2-256",)
    assert probe.response.integrity == ("HMAC-SHA2-256-128",)


def test_parse_follows_the_group_named_by_invalid_ke_payload() -> None:
    probe = native.parse_response(_header(41, _invalid_ke(19)), 20, None, sent_spi=_INITIATOR)

    assert probe.response.status is IKEParseStatus.REJECTED
    assert probe.response.responder_notify == "INVALID_KE_PAYLOAD:expects_group_19"


@pytest.mark.parametrize(
    "datagram",
    [
        b"",
        b"\x00" * 27,
        _header(33, _selection(), initiator=b"\x99" * 8),
        _header(33, _selection(), flags=0x08),
        _header(33, _selection(), message_id=1),
    ],
    ids=["empty", "short-header", "foreign-spi", "request-flag", "wrong-message-id"],
)
def test_parse_discards_a_datagram_that_does_not_answer_the_request(datagram: bytes) -> None:
    probe = native.parse_response(datagram, 19, None, sent_spi=_INITIATOR)

    assert probe.response.status is IKEParseStatus.NO_RESPONSE
    assert probe.responder_spi is None


def test_parse_never_credits_a_zero_responder_spi_as_a_selection() -> None:
    probe = native.parse_response(
        _header(33, _selection(), responder=b"\x00" * 8), 19, None, sent_spi=_INITIATOR
    )

    assert probe.response.status is IKEParseStatus.UNBOUND
    assert probe.responder_spi is None


@pytest.mark.parametrize("length", [0, 1, 3, 65535])
def test_parse_survives_a_hostile_payload_length(length: int) -> None:
    body = struct.pack("!BBH", 0, 0, length) + b"\x00" * 16

    probe = native.parse_response(_header(33, body), 19, None, sent_spi=_INITIATOR)

    assert probe.response.status is IKEParseStatus.UNBOUND


def _answer(
    method: int, status: IKEParseStatus, notify: str | None = None, additional: int | None = None
) -> NativeProbe:
    return NativeProbe(
        method,
        additional,
        ParsedIKEResponse(
            mode=IKEMode.IKEV2,
            status=status,
            responder_notify=notify,
            dh_groups=((method, "ECP-256"),) if status is IKEParseStatus.RESPONDED else (),
            encryption=("AES-CBC-128",) if status is IKEParseStatus.RESPONDED else (),
        ),
        responder_spi=_RESPONDER.hex() if status is IKEParseStatus.RESPONDED else None,
        status_notifies=(16388, 16389) if status is IKEParseStatus.RESPONDED else (),
    )


def test_sweep_retries_with_the_group_a_refusal_names(monkeypatch: pytest.MonkeyPatch) -> None:
    sent: list[tuple[int, int | None, int]] = []

    def fake(host, port, method, *, additional=None, timeout=4.0, retries=1, **_):
        sent.append((method, additional, retries))
        if method == 14:
            return _answer(14, IKEParseStatus.RESPONDED, additional=additional)
        return _answer(method, IKEParseStatus.REJECTED, "INVALID_KE_PAYLOAD:expects_group_14")

    monkeypatch.setattr(native, "probe", fake)

    probes = native_sweep.sweep("vpn.example", 500)

    assert sent[:2] == [(19, None, 1), (14, None, 1)]
    assert (
        next(p.key_exchange for p in probes if p.response.status is IKEParseStatus.RESPONDED) == 14
    )
    # Once the responder has answered, silence is a refusal and is not retried.
    assert all(retries == 0 for _, _, retries in sent[2:])
    assert [additional for method, additional, _ in sent if additional] == [31, 36, 35, 37, 20]


def test_sweep_stops_offering_once_the_deadline_passes(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[int] = []

    def fake(host, port, method, **_):
        calls.append(method)
        return _answer(method, IKEParseStatus.NO_RESPONSE)

    monkeypatch.setattr(native, "probe", fake)

    probes = native_sweep.sweep("vpn.example", 500, deadline=time.monotonic() - 1)

    assert probes == ()
    assert calls == []


def _source(mode: str = "ikev2", port: int = 500, **extra: str) -> ScanSource:
    return ScanSource(
        kind=SourceKind.ENDPOINT,
        locator=f"ike://vpn.example:{port}",
        protocol="ike",
        metadata={"asset_id": "asset-1", "mode": mode, "nat_t": "false", **extra},
    )


@pytest.fixture
def adapter(monkeypatch: pytest.MonkeyPatch) -> NativeIkeAdapter:
    monkeypatch.setattr(native_adapter, "available_methods", lambda *_: (19,))
    monkeypatch.setattr(native_adapter, "_openssl_version", lambda *_: "OpenSSL 3.5.8")
    return NativeIkeAdapter()


def _canned(monkeypatch: pytest.MonkeyPatch, probes: tuple[NativeProbe, ...]) -> None:
    monkeypatch.setattr(native_adapter, "sweep", lambda *_, **__: probes)


def test_adapter_numbers_each_exchange_from_the_offset_it_is_given(
    adapter: NativeIkeAdapter, monkeypatch: pytest.MonkeyPatch
) -> None:
    _canned(
        monkeypatch,
        (
            _answer(19, IKEParseStatus.RESPONDED),
            _answer(20, IKEParseStatus.NO_RESPONSE),
            _answer(19, IKEParseStatus.RESPONDED, additional=36),
        ),
    )

    collected = adapter.run(_source(first_attempt="4"), timeout_seconds=8)

    assert collected.failure is None
    assert adapter.last_probe_count == 3
    assert sorted({row.attempt_number for row in collected.evidence if row.attempt_number}) == [
        4,
        5,
        6,
    ]
    assert any(row.evidence_type == "ike.addke.not_selected" for row in collected.evidence)
    assert any(row.evidence_type == "ike.intermediate.absent" for row in collected.evidence)


def test_adapter_reports_silence_with_the_ike_scan_category(
    adapter: NativeIkeAdapter, monkeypatch: pytest.MonkeyPatch
) -> None:
    _canned(monkeypatch, (_answer(19, IKEParseStatus.NO_RESPONSE),))

    collected = adapter.run(_source(), timeout_seconds=8)

    categories = {row.failure_category for row in collected.evidence}
    assert categories == {FailureCategory.IKE_TARGET_NO_RESPONSE}


def test_adapter_refuses_ikev1_and_a_host_without_key_material(
    adapter: NativeIkeAdapter, monkeypatch: pytest.MonkeyPatch
) -> None:
    refused = adapter.run(_source(mode="ikev1_main"), timeout_seconds=8)
    assert refused.failure is not None
    assert refused.failure.kind is CollectionFailureKind.UNSUPPORTED
    assert adapter.last_probe_count == 0

    monkeypatch.setattr(native_adapter, "available_methods", lambda *_: ())
    missing = adapter.run(_source(), timeout_seconds=8)
    assert missing.failure is not None
    assert missing.failure.kind is CollectionFailureKind.UNAVAILABLE
    assert adapter.dependency().failure_category is FailureCategory.LOCAL_OPENSSL_MISSING


def test_adapter_turns_a_local_socket_fault_into_a_typed_failure(
    adapter: NativeIkeAdapter, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(*_, **__):
        raise native.LocalProbeError("cannot bind source port 0")

    monkeypatch.setattr(native_adapter, "sweep", broken)

    collected = adapter.run(_source(), timeout_seconds=8)

    assert collected.evidence == ()
    assert collected.failure is not None
    assert collected.failure.kind is CollectionFailureKind.UNAVAILABLE


class _SilentIkeScan:
    """An ike-scan double that is installed and hears nothing."""

    def run(self, source: ScanSource, *, timeout_seconds: int) -> IkeProbeResult:
        return IkeProbeResult()

    def dependency(self) -> ExternalToolDependency:
        return ExternalToolDependency(name="ike-scan", version="1.9.6")


def test_scanner_completes_when_only_the_native_pass_is_answered(
    adapter: NativeIkeAdapter, monkeypatch: pytest.MonkeyPatch
) -> None:
    _canned(
        monkeypatch,
        (
            _answer(19, IKEParseStatus.RESPONDED),
            _answer(20, IKEParseStatus.NO_RESPONSE),
            _answer(19, IKEParseStatus.RESPONDED, additional=36),
        ),
    )
    scanner = IKEScanner(_SilentIkeScan(), native=adapter, local_sessions=False)

    result = scanner.scan(parse_ike_target("vpn.example"), timeout_seconds=8)

    assert result.scan.status == "completed"
    assert result.scan.total_attempts == 3 + 3
    assert {item.name for item in result.dependencies} == {"ike-scan", "openssl"}
    assert any(row.observation_type is ObservationType.OBSERVED for row in result.evidence)
    names = [
        item["name"]
        for item in build_cbom_payload(result)["metadata"]["properties"]
        if item["name"].endswith(".evidence_id")
    ]
    assert len(names) == len(set(names)) > 0


def test_scanner_stays_no_response_when_both_backends_hear_nothing(
    adapter: NativeIkeAdapter, monkeypatch: pytest.MonkeyPatch
) -> None:
    _canned(monkeypatch, (_answer(19, IKEParseStatus.NO_RESPONSE),))
    scanner = IKEScanner(_SilentIkeScan(), native=adapter, local_sessions=False)

    result = scanner.scan(parse_ike_target("vpn.example"), timeout_seconds=8)

    assert result.scan.status == "no_response"


def test_scanner_without_a_native_pass_sends_only_what_its_adapter_sends() -> None:
    result = IKEScanner(_SilentIkeScan(), local_sessions=False).scan(
        parse_ike_target("vpn.example"), timeout_seconds=8
    )

    assert result.scan.total_attempts == 3
    assert [item.name for item in result.dependencies] == ["ike-scan"]


def test_environment_switch_disables_the_native_pass(monkeypatch: pytest.MonkeyPatch) -> None:
    assert configured_native() is None
    monkeypatch.setenv("QUREDDY_NATIVE_IKE", "1")
    assert isinstance(configured_native(), NativeIkeAdapter)


def test_parse_counts_vendor_id_octets_without_the_header_or_body() -> None:
    """Payload type 43, RFC 7296 section 3.12, follows the SA in the chain."""
    vendor = b"another-opaque-id"
    sa = bytearray(_selection())
    sa[0] = 43
    body = bytes(sa) + struct.pack("!BBH", 0, 0, 4 + len(vendor)) + vendor

    probe = native.parse_response(_header(33, body), 19, None, sent_spi=_INITIATOR)

    assert probe.response.status is IKEParseStatus.RESPONDED
    assert probe.response.vendor_id_lengths == (len(vendor),)
    assert vendor.hex() not in repr(probe)


def test_parse_reports_no_vendor_id_when_the_responder_sends_none() -> None:
    probe = native.parse_response(_header(33, _selection()), 19, None, sent_spi=_INITIATOR)

    assert probe.response.vendor_id_lengths == ()


def test_parse_counts_repeated_vendor_id_payloads() -> None:
    """Counting payloads does not require comparing or storing their bodies."""
    vendor = b"opaque-sample-id"
    payload = struct.pack("!BBH", 43, 0, 4 + len(vendor)) + vendor
    last = struct.pack("!BBH", 0, 0, 4 + len(vendor)) + vendor
    sa = bytearray(_selection())
    sa[0] = 43

    probe = native.parse_response(
        _header(33, bytes(sa) + payload + last), 19, None, sent_spi=_INITIATOR
    )

    assert probe.response.vendor_id_lengths == (len(vendor), len(vendor))


def test_an_unbound_reply_carries_no_vendor_ids() -> None:
    """An unbound reply cannot supply Vendor ID metadata."""
    vendor = b"opaque-sample-id"
    sa = bytearray(_selection())
    sa[0] = 43
    body = bytes(sa) + struct.pack("!BBH", 0, 0, 4 + len(vendor)) + vendor

    probe = native.parse_response(
        _header(33, body, responder=bytes(8)), 19, None, sent_spi=_INITIATOR
    )

    assert probe.response.status is IKEParseStatus.UNBOUND
    assert probe.response.vendor_id_lengths == ()


def test_vendor_id_lengths_agree_across_parsers_at_both_limits() -> None:
    """Only complete bodies in the accepted range consume a slot."""
    from qureddy.scanners.ike.parser import parse_ike_scan_output  # noqa: PLC0415
    from qureddy.scanners.ike.types import IKEMode  # noqa: PLC0415

    lengths = (0, 257, 256, 1, 1, *range(2, 39))
    text = "IKEv2 SA_INIT Handshake returned\n" + "".join(f"VID={'ab' * n}\n" for n in lengths)
    parsed = parse_ike_scan_output(IKEMode.IKEV2, text=text)
    sa = bytearray(_selection())
    sa[0] = 43
    for index, length in enumerate(lengths, start=1):
        sa.extend(struct.pack("!BBH", 0 if index == len(lengths) else 43, 0, length + 4))
        sa.extend(b"\xab" * length)
    probe = native.parse_response(_header(33, bytes(sa)), 19, None, sent_spi=_INITIATOR)

    assert (
        parsed.vendor_id_lengths == probe.response.vendor_id_lengths == (256, 1, 1, *range(2, 31))
    )
