# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Read one completed swanctl --initiate transcript per file, without network access."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from ipaddress import ip_address
from typing import TYPE_CHECKING

from qureddy.core.models import IkeSession
from qureddy.scanners.ike.parser import ParsedIKEResponse
from qureddy.scanners.ike.types import IKEMode, IKEParseStatus

if TYPE_CHECKING:
    from pathlib import Path

    from qureddy.core.models import ScanTarget

_MAX_LOG = 256 * 1024
_MAX_LINE = 4096
_EXPECTED_POLICIES = 2
_MAX_SESSIONS = 16
_UDP_ENCAPSULATION = 4500
_CERT_REQUEST = re.compile(r'\[IKE\] sending cert request for "[^"]+"')
_START = re.compile(
    r"\[IKE\] initiating (Main Mode |Aggressive Mode |)IKE_SA (\S+\[\d+\]) to (\S+)"
)
_MODES = {
    "Main Mode ": (IKEMode.IKEV1_MAIN, "ID_PROT"),
    "Aggressive Mode ": (IKEMode.IKEV1_AGGRESSIVE, "AGGRESSIVE"),
    "": (IKEMode.IKEV2, "IKE_SA_INIT"),
}
IKE_GROUPS = {
    "MODP_2048": (14, "modp2048"),
    "MODP_3072": (15, "modp3072"),
    "MODP_4096": (16, "modp4096"),
    "ECP_256": (19, "ecp256"),
    "ECP_384": (20, "ecp384"),
    "ECP_521": (21, "ecp521"),
    "CURVE_25519": (31, "curve25519"),
}
_PACKET = re.compile(
    r"\[NET\] (sending|received) packet: from (\S+)\[(\d+)\] to (\S+)\[(\d+)\] \(\d+ bytes\)"
)
_PSK_METHOD = "pre-shared key"
_PEER = re.compile(
    rf"\[IKE\] authentication of '([^']+)' with ([A-Z0-9_]{{1,64}}|{_PSK_METHOD}) successful"
)
# swanctl announces local PSK use before IKE_AUTH. Only the peer reports success.
_LOCAL = re.compile(
    r"\[IKE\] authentication of '([^']+)' \(myself\)"
    rf"(?:(?: with [A-Z0-9_]+)? successful| with {_PSK_METHOD})"
)
_ESTABLISHED = re.compile(
    r"\[IKE\] IKE_SA (\S+) established between ([^\[]+)\[(.*?)\]\.\.\.([^\[]+)\[(.*?)\]"
)
_CHILD = re.compile(
    r"\[IKE\] CHILD_SA \S+\{\d+\} established with SPIs [0-9a-f]{8}_i [0-9a-f]{8}_o and TS .+"
)
_PROPOSAL = re.compile(
    r"\[CFG\] selected proposal: (IKE|ESP):([A-Z][A-Z0-9_]*(?:/[A-Z][A-Z0-9_]*)*)"
)
_REPLY = re.compile(r"\[ENC\] parsed ([A-Z_]+) response [0-9]+ \[ .+ \]")


@dataclass(frozen=True, slots=True)
class Session:
    """Only retain safe policy values and a digest. Never retain identities or SPIs."""

    response: ParsedIKEResponse
    facts: IkeSession
    uses_4500: bool
    endpoint: str


def _one(pattern: re.Pattern[str], lines: list[str]) -> tuple[int, re.Match[str]]:
    """An absent or ambiguous event cannot establish the session."""
    (entry,) = [(i, m) for i, line in enumerate(lines) if (m := pattern.fullmatch(line))]
    return entry


def _validate_ports(sent: list[int], received: list[int], port: int) -> None:
    """UDP 4500 also occurs with MOBIKE. Only attest the IKE transport."""
    if not sent or sent[0] != port or set(sent) != set(received):
        raise ValueError("Unbound exchange ports")
    if not set(sent) <= {port, _UDP_ENCAPSULATION}:
        raise ValueError("Unexpected exchange port")


def _ports(lines: list[str], local: str, peer: str, port: int) -> bool:
    """Bind the first destination and all observed network events to the same pair."""
    sent: list[int] = []
    received: list[int] = []
    for line in lines:
        if not line.startswith("[NET]"):
            continue
        packet = _PACKET.fullmatch(line)
        if not packet:
            raise ValueError("Malformed packet event")
        direction, src, sport, dst, dport = packet.groups()
        sending = direction == "sending"
        if (src, dst) != ((local, peer) if sending else (peer, local)):
            raise ValueError("Different peer")
        (sent if sending else received).append(int(dport if sending else sport))
    _validate_ports(sent, received, port)
    return _UDP_ENCAPSULATION in sent


def _exchange(lines: list[str], target: ScanTarget) -> tuple[IKEMode, bool, str, int]:
    """Require mode-specific replies and successful authentication on both sides."""
    start, initial = _one(_START, lines)
    # A configured CA can produce certificate requests before initiation.
    if any(not _CERT_REQUEST.fullmatch(line) for line in lines[:start]):
        raise ValueError("Unexpected event before initiation")
    mode, label = _MODES[initial[1]]
    ike, established = _one(_ESTABLISHED, lines)
    name, local, own_id, peer, peer_id = established.groups()
    if initial[2] != name or initial[3] != peer or ip_address(peer) != ip_address(target.host):
        raise ValueError("Different IKE SA or target")
    mine, own = _one(_LOCAL, lines)
    theirs, remote = _one(_PEER, lines)
    if (own[1], remote[1]) != (own_id, peer_id):
        raise ValueError("Different identities")
    if not start < min(mine, theirs) <= max(mine, theirs) < ike:
        raise ValueError("Out-of-order authentication")
    _check_replies(lines[start:ike], label)
    return mode, _ports(lines, local, peer, target.port), remote[2], ike


def _check_replies(lines: list[str], label: str) -> None:
    """The connection name alone never identifies a mode."""
    replies = [match[1] for line in lines if (match := _REPLY.fullmatch(line))]
    expected = [label, "IKE_AUTH"] if label == "IKE_SA_INIT" else [label]
    if list(dict.fromkeys(replies)) != expected:
        raise ValueError("Inconsistent exchange mode")


def _selection(lines: list[str], established: int) -> tuple[str, str]:
    """Keep the complete IKE and ESP selections separate and in order."""
    child, _ = _one(_CHILD, lines)
    selections = [(i, m) for i, line in enumerate(lines) if (m := _PROPOSAL.fullmatch(line))]
    first, second = selections
    if (first[1][1], second[1][1]) != ("IKE", "ESP"):
        raise ValueError("Missing policy selection")
    if (
        not 0 < first[0] < established < second[0] < child
        or lines[-1] != "initiate completed successfully"
    ):
        raise ValueError("Incomplete Child SA")
    return first[1][2], second[1][2]


def _named_transforms(transforms: list[str], prefix: str) -> tuple[str, ...]:
    """Keep the exact strongSwan identifiers for the selected transform type."""
    return tuple(s for s in transforms if s.startswith(prefix))


def _response(mode: IKEMode, proposal: str) -> ParsedIKEResponse:
    """Extract only named IKE algorithms, keeping unsupported groups in the original tuple."""
    cipher, *rest = proposal.split("/")
    prfs = _named_transforms(rest, "PRF_")
    if not prfs:
        raise ValueError("Missing IKE transforms")
    return ParsedIKEResponse(
        mode=mode,
        status=IKEParseStatus.RESPONDED,
        encryption=(cipher,),
        prf=prfs,
        integrity=_named_transforms(rest, "HMAC_"),
        dh_groups=tuple(IKE_GROUPS[s] for s in rest if s in IKE_GROUPS),
    )


def _validate_transcript(lines: list[str]) -> None:
    """Reject failed, mixed or oversized transcripts without echoing any input."""
    if not lines or max(map(len, lines)) > _MAX_LINE:
        raise ValueError("Invalid transcript")
    if any("failed" in line.casefold() for line in lines):
        raise ValueError("Expected one successful initiation")
    if sum(line.startswith("[CFG] selected proposal:") for line in lines) != _EXPECTED_POLICIES:
        raise ValueError("Expected one IKE selection and one ESP selection")


def _read_log(path: Path) -> bytes:
    """Bound the raw input before text decoding or any regular expression matching."""
    if not path.is_file():
        raise ValueError("Expected a regular file")
    with path.open("rb") as log:
        raw = log.read(_MAX_LOG + 1)
    if not raw or len(raw) > _MAX_LOG:
        raise ValueError("Invalid log size")
    return raw


def _session(path: Path, target: ScanTarget) -> Session:
    """Keep one selected IKE policy paired with its ESP Child SA."""
    raw = _read_log(path)
    lines = raw.decode("utf-8").strip().splitlines()
    _validate_transcript(lines)
    if lines.count("initiate completed successfully") != 1:
        raise ValueError("Expected a single completed session")
    mode, uses_4500, auth, established = _exchange(lines, target)
    ike, esp = _selection(lines, established)
    facts = IkeSession(
        log_sha256=hashlib.sha256(raw).hexdigest(),
        ike_proposal=ike,
        esp_proposal=esp,
        peer_authentication="PSK" if auth == _PSK_METHOD else auth,
    )
    return Session(_response(mode, ike), facts, uses_4500, target.locator)


def read_sessions(paths: list[Path], target: ScanTarget) -> tuple[Session, ...]:
    """Validate the whole batch before producing any report or invoking an adapter."""
    if not 0 < len(paths) <= _MAX_SESSIONS:
        raise ValueError("--strongswan-log accepts 1 to 16 session logs")
    records: list[Session] = []
    for index, path in enumerate(paths, 1):
        try:
            record = _session(path, target)
        except (OSError, ValueError) as exc:
            raise ValueError(
                f"--strongswan-log #{index}: expected one completed IKE and ESP session for the target IP and port"
            ) from exc
        if record in records:
            raise ValueError(f"--strongswan-log #{index}: duplicate session log")
        records.append(record)
    return tuple(records)
