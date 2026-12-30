# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Read installed ESP Child SAs from a local strongSwan client during discovery."""

from __future__ import annotations

import re
import shutil
import socket
from ipaddress import ip_address
from typing import TYPE_CHECKING

import structlog

from qureddy.core.ids import new_id
from qureddy.core.models import (
    Confidence,
    Evidence,
    IkeInstalledSession,
    IkeProbeState,
    IkeTransport,
    ObservationType,
    ScanTarget,
)
from qureddy.scanners.common.process import run_bounded
from qureddy.scanners.ike.evidence import algorithm_evidence
from qureddy.scanners.ike.strongswan import IKE_GROUPS

if TYPE_CHECKING:
    from collections.abc import Iterator

_LOG = structlog.get_logger(__name__)
_LIST = ("--list-sas", "--noblock", "--pretty", "--uri", "unix:///var/run/charon.vici")
_MAX_BYTES = 1024 * 1024
_MAX_CHILDREN = 16
_FIELDS = frozenset(
    {
        "version",
        "state",
        "initiator",
        "remote-host",
        "remote-port",
        "protocol",
        "encr-alg",
        "encr-keysize",
        "prf-alg",
        "integ-alg",
        "dh-group",
        "packets-in",
        "packets-out",
    }
)
_ALGORITHM = re.compile(r"[A-Z][A-Z0-9_]{0,63}")
type Fields = dict[str, str]


def _check_header(line: str, prefix: str) -> None:
    """Only list-sa events are admissible at the top level."""
    if not prefix and line != "list-sa event {":
        raise ValueError("Unexpected event")
    if not line.startswith(prefix) or not line.endswith(" {"):
        raise ValueError("Invalid section header")


def _blocks(lines: list[str], indent: int) -> Iterator[list[str]]:
    """Read complete sibling sections at one indentation level, ignoring their names."""
    prefix = " " * indent
    start = 0
    for i, line in enumerate(lines):
        if line == prefix + "}":
            _check_header(lines[start], prefix)
            yield lines[start + 1 : i]
            start = i + 1
    if start != len(lines):
        raise ValueError("Truncated association")


def _fields(lines: list[str], indent: int) -> Fields:
    """Whitelist scalar fields. Names, identities, certificates, selectors and SPIs stay local."""
    result: Fields = {}
    prefix = " " * indent
    for line in lines:
        if not line.startswith(prefix):
            raise ValueError("Unexpected indentation")
        key, sep, value = line[indent:].partition(" = ")
        if sep and key in _FIELDS:
            if key in result:
                raise ValueError("Ambiguous association field")
            result[key] = value
    return result


def _unique_address(host: str) -> str:
    """Resolve at most once per snapshot and skip ambiguous hostname bindings."""
    try:
        return str(ip_address(host))
    except ValueError:
        addresses = socket.getaddrinfo(host, None, type=socket.SOCK_DGRAM)
        (address,) = {str(ip_address(str(addr[4][0]))) for addr in addresses}
        return address


def _matches(sa: Fields, address: str, port: int) -> bool:
    """Require an established initiator association for the requested IP and UDP port."""
    if (sa.get("state"), sa.get("initiator")) != ("ESTABLISHED", "yes"):
        return False
    if sa.get("remote-port") != str(port) or sa.get("version") not in {"1", "2"}:
        return False
    return str(ip_address(sa["remote-host"])) == address


def _proposal(fields: Fields, *, ike: bool) -> str:
    """Use the daemon's named selection. Never infer a cipher or group from a bit count."""
    cipher = fields["encr-alg"]
    if "encr-keysize" in fields:
        cipher += "_" + str(int(fields["encr-keysize"]))
    parts = [cipher]
    if "integ-alg" in fields:
        parts.append(fields["integ-alg"])
    if ike:
        parts.append(fields["prf-alg"])
    if "dh-group" in fields:
        parts.append(fields["dh-group"])
    if not all(_ALGORITHM.fullmatch(part) for part in parts):
        raise ValueError("Invalid algorithm identifier")
    return "/".join(parts)


def _children(parent: list[str], address: str, port: int) -> Iterator[tuple[Fields, Fields]]:
    """Never associate policy or counters across different IKE sessions."""
    if "    child-sas {" not in parent:
        return
    pivot = parent.index("    child-sas {")
    sa = _fields(parent[:pivot], 4)
    if not _matches(sa, address, port):
        return
    if parent[-1] != "    }":
        raise ValueError("Incomplete child list")
    for block in _blocks(parent[pivot + 1 : -1], 6):
        child = _fields(block, 8)
        if (child.get("state"), child.get("protocol")) == ("INSTALLED", "ESP"):
            yield sa, child


def _associations(text: str, target: ScanTarget) -> Iterator[tuple[Fields, Fields]]:
    """An interrupted list is never positive evidence, even if the first SA was complete."""
    lines = text.splitlines()
    if lines[-2:] != ["list-sas reply {", "}"]:
        raise ValueError("Incomplete list-sas response")
    events = lines[:-2]
    if not events:
        return
    address = _unique_address(target.host)
    for event in _blocks(events, 0):
        (parent,) = _blocks(event, 2)
        yield from _children(parent, address, target.port)


def _counter(child: Fields, field: str) -> int | None:
    """Preserve zero and distinguish it from an unavailable counter."""
    value = child.get(field)
    return int(value) if value is not None else None


def _installed(sa: Fields, child: Fields, asset_id: str, number: int) -> list[Evidence]:
    """Keep the active association distinct from a probe and from a saved transcript."""
    session = IkeInstalledSession(
        ike_proposal=_proposal(sa, ike=True),
        esp_proposal=_proposal(child, ike=False),
        packets_in=_counter(child, "packets-in"),
        packets_out=_counter(child, "packets-out"),
    )
    record = Evidence(
        id=new_id("ev"),
        asset_id=asset_id,
        protocol="ike",
        source="strongSwan/list-sas",
        evidence_type="ike.session.installed",
        observation_type=ObservationType.OBSERVED,
        protocol_version="IKEv" + sa["version"],
        confidence=Confidence.MEDIUM,
        transport=IkeTransport.UDP,
        probe_state=IkeProbeState.NEGOTIATED,
        probe_identity=f"swanctl:installed:{number}",
        ike_installed=session,
    )
    transforms: list[tuple[str, int | None, str]] = [
        ("ike.cipher", None, session.ike_proposal.partition("/")[0]),
        ("ike.prf", None, sa["prf-alg"]),
    ]
    if "integ-alg" in sa:
        transforms.append(("ike.integrity", None, sa["integ-alg"]))
    if group := IKE_GROUPS.get(sa.get("dh-group", "")):
        transforms.append(("ike.dh_group", *group))
    return [record, *algorithm_evidence(record, tuple(transforms))]


def _read_client(binary: str, timeout: int) -> str:
    """Pin the command to the local UNIX socket. Never log either process stream."""
    result = run_bounded([binary, *_LIST], timeout_seconds=min(timeout, 2), output_limit=_MAX_BYTES)
    if result.return_code or result.timed_out or result.output_limited:
        raise OSError("Local strongSwan state unavailable")
    return result.stdout.decode()


def local_session_evidence(
    target: ScanTarget, asset_id: str, timeout_seconds: int
) -> list[Evidence]:
    """Best effort, read-only, bounded. An unavailable local client cannot fail discovery."""
    binary = shutil.which("swanctl")
    if not binary:
        return []
    try:
        text = _read_client(binary, timeout_seconds)
        rows: list[Evidence] = []
        for number, (sa, child) in enumerate(_associations(text, target), 1):
            if number > _MAX_CHILDREN:
                raise ValueError("Too many installed children")
            rows.extend(_installed(sa, child, asset_id, number))
        return rows
    except (OSError, ValueError, KeyError) as exc:
        _LOG.debug("ike.local_sessions_skipped", reason=type(exc).__name__)
        return []
