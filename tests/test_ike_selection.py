# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Replay the two local Main Mode SA messages with non-identifying cookies."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from qureddy.cli import app
from qureddy.scanners.common.process import ProcessOutput
from qureddy.scanners.ike import main_capture
from qureddy.scanners.ike.main_exchange import verified_offers
from tests.test_ike_adapter import _tool

# The lab sender used a four-byte duration. strongSwan reordered the attributes
# and sent an equivalent basic duration. Vendor IDs are outside the proposal.
_REQUEST = bytes.fromhex(
    "0102030405060708 0000000000000000 01100200 00000000 00000058"
    "0000003c 00000001 00000001 00000030 01010001 00000028 01010000"
    "80010007 80020004 80030003 8004000e 800e0100 800b0001 000c0004 00007080"
)
_RESPONSE = bytes.fromhex(
    "0102030405060708 1122334455667788 01100200 00000000 00000054"
    "00000038 00000001 00000001 0000002c 01010001 00000024 01010000"
    "80010007 800e0100 80020004 8004000e 80030003 800b0001 800c7080"
)
_TEXT = (
    "lab\tMain Mode Handshake returned\n\tHDR=(CKY-R=1122334455667788)\n"
    "\tSA=(Enc=AES KeyLength=256 Hash=SHA2-256 Group=14:modp2048 Auth=RSA_Sig LifeType=Seconds LifeDuration=28800)\n"
    "Ending ike-scan: 1 returned handshake; 0 returned notify"
)


def test_bound_sender_policy_survives_attribute_order_and_encoding() -> None:
    assert verified_offers(_REQUEST, _RESPONSE, _TEXT) == (
        "Enc=AES Hash=SHA2-256 Auth=RSA_Sig Group=14 KeyLength=256 LifeType=Seconds LifeDuration=28800",
    )


def test_other_exchange_and_partial_data_cannot_verify_policy() -> None:
    assert not verified_offers(_REQUEST, _RESPONSE, _TEXT.replace("1122", "aa22"))
    assert not verified_offers(_REQUEST, _RESPONSE, _TEXT.replace("256 Hash", "128 Hash"))
    assert not verified_offers(_REQUEST, b"x" + _RESPONSE[1:], _TEXT)
    assert not verified_offers(_REQUEST, _RESPONSE[:-1], _TEXT)
    assert not verified_offers(_REQUEST, _RESPONSE, _TEXT + " truncated")
    for end in range(len(_REQUEST)):
        assert not verified_offers(_REQUEST[:end], _RESPONSE, _TEXT)


@pytest.mark.parametrize("changed", ["800e0080", "80030003", "800f0100", "000e00ff"])
def test_altered_duplicate_unknown_and_overlong_attributes_fail_closed(changed: str) -> None:
    request = _REQUEST.replace(bytes.fromhex("800e0100"), bytes.fromhex(changed))
    assert not verified_offers(request, _RESPONSE, _TEXT)


def test_verify_one_complete_alternative_by_number() -> None:
    # Two transforms, with different key lengths. The gateway chooses number two.
    message = bytearray(_REQUEST + _REQUEST[48:])
    message[27], message[31], message[43], message[47] = 128, 100, 88, 2
    message[48], message[92] = 3, 2
    message[74:76] = bytes.fromhex("0080")
    reply = bytearray(_RESPONSE)
    reply[52] = 2
    offers = verified_offers(bytes(message), bytes(reply), _TEXT)
    assert len(offers) == 2
    assert "KeyLength=128" in offers[0]
    assert "KeyLength=256" in offers[1]
    assert not verified_offers(bytes(message), _RESPONSE, _TEXT)
    message[95] = 1
    assert not verified_offers(bytes(message), bytes(reply), _TEXT)


@pytest.mark.parametrize(
    "args",
    [
        ["192.0.2.1", "--source-port", "34567"],
        ["127.0.0.1"],
        ["127.0.0.1:1500", "--source-port", "1500"],
        ["127.0.0.1:1500", "--nat-t", "--source-port", "4500"],
    ],
)
def test_verify_main_rejects_out_of_scope_before_execution(args: list[str]) -> None:
    run = CliRunner().invoke(app, ["scan", "ike", *args, "--verify-main"])
    assert run.exit_code == 4
    assert "--verify-main requires" in run.output


@pytest.mark.parametrize("scenario", ["udp", "nat_t", "missing", "reversed", "denied", "default"])
def test_local_selection_in_cli(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, scenario: str
) -> None:
    """Replay the two packet fields via the capture boundary and an actual CLI child."""
    sender = _tool(
        tmp_path,
        f"""
if '--version' in sys.argv:
    print('ike-scan 1.9.5')
elif '--aggressive' in sys.argv or '--ikev2' in sys.argv:
    print('Ending ike-scan: 0 returned handshake; 0 returned notify')
else:
    print({_TEXT!r})
""",
    )
    files: list[Path] = []
    nat = scenario == "nat_t"
    port = 4500 if nat else 1500
    marker = "00000000" if nat else ""
    sent = f"34567\t{port}\t{marker}{_REQUEST.hex()}\n"
    received = f"{port}\t34567\t{marker}{_RESPONSE.hex()}\n"

    def capture(cmd: list[str], *, timeout_seconds: int, output_limit: int) -> ProcessOutput:
        assert timeout_seconds <= 5
        assert output_limit <= 32768
        if cmd[0] == "dumpcap":
            assert cmd[cmd.index("-c") + 1] == "2"
            assert "127.0.0.1" in cmd[cmd.index("-f") + 1]
            files.append(Path(cmd[-1]))
            if scenario == "denied":
                return ProcessOutput(1, b"", b"denied", 1)
            files[-1].write_bytes(b"ready")
            return ProcessOutput(0, b"", b"", 1)
        assert cmd[0] == "tshark"
        rows = {"missing": sent, "reversed": received + sent}.get(scenario, sent + received)
        return ProcessOutput(0, rows.encode(), b"", 1)

    monkeypatch.setattr(main_capture, "platform", "linux")
    monkeypatch.setattr(main_capture, "run_bounded", capture)
    monkeypatch.setattr(main_capture, "which", lambda name: name)
    dest = tmp_path / "scan.json"
    args = [
        "scan",
        "ike",
        f"127.0.0.1:{port}",
        "--source-port",
        "34567",
        "--ike-scan",
        sender,
        "--quiet",
        "--format",
        "json",
        "--output",
        str(dest),
    ]
    if scenario != "default":
        args.append("--verify-main")
    if nat:
        args.append("--nat-t")
    result = CliRunner().invoke(app, args)
    assert result.exit_code == 0, result.output
    data = json.loads(dest.read_bytes())
    main = [row for row in data["evidence"] if row["ike_exchange_mode"] == "ikev1_main"]
    assert len(main) == 4
    selected = scenario in {"udp", "nat_t"}
    assert {row["probe_state"] for row in main} == {"negotiated" if selected else "offered"}
    assert bool(main[0]["probe_result"].get("ike_main_offers")) == selected
    assert data["summary"]["quscore"]["score"] == 300
    assert len(files) == (0 if scenario == "default" else 1)
    assert all(not path.parent.exists() for path in files)
