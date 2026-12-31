# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Optional, bounded verification of a Main Mode selection on IPv4 loopback."""

from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from shutil import which
from sys import platform
from tempfile import TemporaryDirectory
from typing import TYPE_CHECKING

from qureddy.core.logging import get_logger
from qureddy.scanners.common.process import ProcessOutput, run_bounded
from qureddy.scanners.ike.main_exchange import verified_offers

if TYPE_CHECKING:
    from collections.abc import Callable
    from concurrent.futures import Future

_LOG = get_logger(__name__)
_INTERFACES = {"darwin": "lo0", "linux": "lo"}
_NAT_PORT = 4500
_MAX_PORT = 65535
_MARKER = bytes(4)


def check_local_main(host: str, port: int, source: int, *, nat_t: bool) -> None:
    """Limit observation to a known, distinct UDP port pair on this machine."""
    if host != "127.0.0.1" or not 0 < port <= _MAX_PORT:
        raise ValueError("--verify-main requires a 127.0.0.1 target")
    if not 0 < source <= _MAX_PORT or source == port or (nat_t and source == _NAT_PORT):
        raise ValueError(
            "--verify-main requires a nonzero --source-port distinct from the target port"
        )
    _require_tools()


def _require_tools() -> None:
    if platform not in _INTERFACES:
        raise OSError("--verify-main requires macOS or Linux")
    if not all(map(which, ("dumpcap", "tshark"))):
        raise OSError("--verify-main requires dumpcap and tshark on PATH")


def _filter(source: int, port: int, *, nat_t: bool) -> str:
    # Only unencrypted initial Main Mode SA messages. Exclude later exchanges.
    start = 28 if nat_t else 24
    marker = "udp[8:4]=0 and " if nat_t else ""
    return (
        f"src host 127.0.0.1 and dst host 127.0.0.1 and udp and port {source} and port {port} and "
        f"{marker}udp[{start}:4]=0x01100200 and udp[{start + 4}:4]=0"
    )


def _capture_args(path: Path, source: int, port: int, *, nat_t: bool) -> list[str]:
    """Bound the capture by packet count, snapshot length and elapsed time."""
    return [
        "dumpcap",
        "-q",
        "-p",
        "-i",
        _INTERFACES[platform],
        "-f",
        _filter(source, port, nat_t=nat_t),
        "-a",
        "duration:3",
        "-c",
        "2",
        "-s",
        "4096",
        "-w",
        str(path),
    ]


def _payload(row: bytes, source: int, port: int, *, nat_t: bool) -> bytes:
    src, dst, data = row.split(b"\t")
    if (int(src), int(dst)) != (source, port):
        raise ValueError("Unexpected UDP direction")
    packet = bytes.fromhex(data.decode("ascii"))
    if nat_t and not packet.startswith(_MARKER):
        raise ValueError("Missing non-ESP marker")
    return packet[len(_MARKER) :] if nat_t else packet


def _success(result: ProcessOutput) -> bool:
    return result.return_code == 0 and not result.timed_out and not result.output_limited


def _read_pair(path: Path, source: int, port: int, text: str, *, nat_t: bool) -> tuple[str, ...]:
    fields = ["-e", "udp.srcport", "-e", "udp.dstport", "-e", "udp.payload"]
    result = run_bounded(
        ["tshark", "-n", "-r", str(path), "-T", "fields", *fields],
        timeout_seconds=4,
        output_limit=32768,
    )
    if not _success(result):
        return ()
    try:
        sent, received = result.stdout.splitlines()
        request = _payload(sent, source, port, nat_t=nat_t)
        reply = _payload(received, port, source, nat_t=nat_t)
    except ValueError:
        return ()
    return verified_offers(request, reply, text)


def _wait_for_header(capture: Future[ProcessOutput], path: Path) -> None:
    """Give dumpcap time to open the interface and write the pcapng header."""
    for _ in range(100):
        if capture.done() or (path.is_file() and path.stat().st_size):
            break
        time.sleep(0.015)


def observe_local_main(
    send: Callable[[], ProcessOutput],
    *,
    host: str,
    port: int,
    source: int,
    nat_t: bool,
) -> tuple[ProcessOutput, tuple[str, ...]]:
    """Observe a single existing call. Never retry the sender to obtain evidence."""
    check_local_main(host, port, source, nat_t=nat_t)
    with (
        TemporaryDirectory(prefix="qureddy-main-") as tmp,
        ThreadPoolExecutor(max_workers=1) as pool,
    ):
        path = Path(tmp) / "main.pcapng"
        capture = pool.submit(
            run_bounded,
            _capture_args(path, source, port, nat_t=nat_t),
            timeout_seconds=5,
            output_limit=8192,
        )
        _wait_for_header(capture, path)
        output = send()
        try:
            if _success(capture.result()) and _success(output):
                text = output.stdout.decode("utf-8", errors="replace")
                if "Main Mode Handshake returned" not in text:
                    return output, ()
                offers = _read_pair(path, source, port, text, nat_t=nat_t)
                if offers:
                    return output, offers
        except OSError:
            _LOG.warning("ike_scan.local_capture_error")
            return output, ()
        _LOG.warning("ike_scan.local_selection_unverified", port=port)
        return output, ()
