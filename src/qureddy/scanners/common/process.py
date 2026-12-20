# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Shared runtime- and output-bounded subprocess execution for scanners."""

from __future__ import annotations

import os
import signal
import subprocess
import threading
import time
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Literal

from qureddy.core.logging import get_logger

_READ_SIZE = 4096
_KILL_WAIT_SECONDS = 2
_SHUTDOWN_GRACE_SECONDS = 5 * 60
_LOG = get_logger(__name__)

StreamName = Literal["stdout", "stderr"]

_ACTIVE_PROCESSES: dict[int, subprocess.Popen[bytes]] = {}
_ACTIVE_PROCESSES_LOCK = threading.Lock()
_SHUTDOWN_EVENT = threading.Event()
_SHUTDOWN_LOCK = threading.Lock()
_SHUTDOWN_SIGNAL: int | None = None


def request_shutdown(signum: int) -> None:
    """Request cooperative scanner shutdown and remember the triggering signal."""
    global _SHUTDOWN_SIGNAL  # noqa: PLW0603 -- one process-wide signal is the contract.
    with _SHUTDOWN_LOCK:
        if _SHUTDOWN_SIGNAL is None:
            _SHUTDOWN_SIGNAL = signum
    _SHUTDOWN_EVENT.set()


def _handle_shutdown(signum: int, _frame: object) -> None:
    """Signal handler: mark shutdown without killing an in-flight probe."""
    request_shutdown(signum)


def install_signal_handlers() -> None:
    """Install cooperative SIGTERM/SIGINT handlers for the CLI process."""
    global _SHUTDOWN_SIGNAL  # noqa: PLW0603 -- reset belongs to the new CLI run.
    with _SHUTDOWN_LOCK:
        _SHUTDOWN_SIGNAL = None
    _SHUTDOWN_EVENT.clear()
    if threading.current_thread() is not threading.main_thread():
        return
    signal.signal(signal.SIGTERM, _handle_shutdown)
    signal.signal(signal.SIGINT, _handle_shutdown)


def shutdown_requested() -> bool:
    """Return whether the current CLI run received SIGTERM or SIGINT."""
    return _SHUTDOWN_EVENT.is_set()


def shutdown_signal() -> int | None:
    """Return the first shutdown signal received by this process, if any."""
    with _SHUTDOWN_LOCK:
        return _SHUTDOWN_SIGNAL


def _register_process(process: subprocess.Popen[bytes]) -> None:
    """Track one active child until its process-group cleanup has completed."""
    with _ACTIVE_PROCESSES_LOCK:
        _ACTIVE_PROCESSES[process.pid] = process


def _unregister_process(process: subprocess.Popen[bytes]) -> None:
    """Remove one child from the active registry without assuming it is still live."""
    with _ACTIVE_PROCESSES_LOCK:
        _ACTIVE_PROCESSES.pop(process.pid, None)


@dataclass(frozen=True, slots=True)
class ProcessOutput:
    """Bounded bytes and typed termination state from one child process."""

    return_code: int
    stdout: bytes
    stderr: bytes
    duration_ms: int
    timed_out: bool = False
    output_limited: bool = False


class _BoundedCapture:
    """Own the synchronized combined-output budget for two pipe readers."""

    def __init__(self, limit: int, reader_count: int) -> None:
        self._limit = limit
        self._buffers = {"stdout": bytearray(), "stderr": bytearray()}
        self._total = 0
        self._active_readers = reader_count
        self._condition = threading.Condition()
        self._stopped = False
        self._output_limited = False

    def append(self, name: StreamName, chunk: bytes) -> bool:
        """Append within the shared limit and return whether reading may continue."""
        with self._condition:
            if self._stopped:
                return False
            remaining = max(self._limit - self._total, 0)
            keep = min(len(chunk), remaining)
            self._buffers[name].extend(chunk[:keep])
            self._total += keep
            if keep != len(chunk):
                self._output_limited = True
                self._condition.notify_all()
                return False
            return True

    def reader_finished(self) -> None:
        """Record a closed child pipe and wake the controller."""
        with self._condition:
            self._active_readers -= 1
            self._condition.notify_all()

    def wait(self, timeout: float) -> tuple[bool, bool]:
        """Wait for all readers or the output limit and return both states."""
        with self._condition:
            self._condition.wait_for(
                lambda: self._active_readers == 0 or self._output_limited,
                timeout=max(timeout, 0),
            )
            return self._active_readers == 0, self._output_limited

    def stop(self) -> None:
        """Prevent readers from mutating the final snapshot."""
        with self._condition:
            self._stopped = True
            self._condition.notify_all()

    def snapshot(self, name: StreamName) -> bytes:
        """Return immutable bytes captured for one child stream."""
        with self._condition:
            return bytes(self._buffers[name])


def _kill_process_tree(process: subprocess.Popen[bytes]) -> None:
    """Force-stop the isolated process group rooted at ``process``."""
    if os.name == "posix":
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:  # pragma: no cover - process-exit race
            pass
        except PermissionError:  # pragma: no cover - OS permission race
            if process.poll() is None:
                process.kill()
        return
    if os.name == "nt":  # pragma: no cover - exercised by Windows CI
        system_root = os.environ.get("SYSTEMROOT", r"C:\Windows")
        taskkill = Path(system_root) / "System32" / "taskkill.exe"
        try:
            # Fixed Windows system utility plus a numeric child PID, never user input.
            subprocess.run(  # noqa: S603  # nosec B603
                [taskkill, "/PID", str(process.pid), "/T", "/F"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
                shell=False,
                timeout=_KILL_WAIT_SECONDS,
            )
        except (OSError, subprocess.TimeoutExpired):  # fmt: skip  # retain parentheses for the pylint parser
            if process.poll() is None:
                process.kill()
        return
    if process.poll() is None:  # pragma: no cover - non-POSIX/Windows fallback
        process.kill()


def _terminate_process_tree_gracefully(process: subprocess.Popen[bytes]) -> int:
    """Send TERM to a child group, then use the existing bounded KILL fallback."""
    if os.name == "posix":
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError:  # pragma: no cover - process-exit race
            pass
        except PermissionError:  # pragma: no cover - OS permission race
            if process.poll() is None:
                process.terminate()
    else:  # pragma: no cover - exercised by Windows CI
        with suppress(ProcessLookupError):
            process.terminate()
    try:
        return_code = process.wait(timeout=_KILL_WAIT_SECONDS)
    except subprocess.TimeoutExpired:
        return_code = _terminate(process, tree=True)
    else:
        # The leader may have exited while descendants still hold the pipes.
        _kill_process_tree(process)
    return return_code


def _terminate(process: subprocess.Popen[bytes], *, tree: bool = False) -> int:
    """Stop a process or its isolated tree and reap the leader within a fixed bound."""
    if tree:
        _kill_process_tree(process)
    elif process.poll() is None:
        process.kill()
    try:
        return process.wait(timeout=_KILL_WAIT_SECONDS)
    except subprocess.TimeoutExpired:  # pragma: no cover - post-kill OS race
        _kill_process_tree(process)
        return process.wait(timeout=_KILL_WAIT_SECONDS)


def _drain_pipe(stream: IO[bytes], name: StreamName, capture: _BoundedCapture) -> None:
    """Drain one child pipe until EOF, stop, or the shared byte limit."""
    try:
        while True:
            chunk = stream.read(_READ_SIZE)
            if not chunk or not capture.append(name, chunk):
                return
    except OSError:  # pragma: no cover - pipe-close OS race
        # The controller closes the process tree when a timeout or limit wins the race.
        return
    finally:
        stream.close()
        capture.reader_finished()


def _start_readers(
    process: subprocess.Popen[bytes], capture: _BoundedCapture
) -> tuple[threading.Thread, ...]:
    """Start one bounded reader for each available child pipe."""
    readers: list[threading.Thread] = []
    for name, stream in (("stdout", process.stdout), ("stderr", process.stderr)):
        if stream is None:  # pragma: no cover - Popen requests both pipes
            continue
        reader = threading.Thread(
            target=_drain_pipe,
            args=(stream, name, capture),
            name=f"qureddy-process-{name}",
            daemon=True,
        )
        reader.start()
        readers.append(reader)
    return tuple(readers)


def run_bounded(argv: list[str], *, timeout_seconds: int, output_limit: int) -> ProcessOutput:
    """Execute list-form argv while bounding runtime and combined output bytes."""
    started = time.monotonic()
    _LOG.info(
        "process.started",
        executable=argv[0],
        timeout_seconds=timeout_seconds,
        output_limit=output_limit,
    )
    with subprocess.Popen(  # noqa: S603 -- argv is list-form and executable is resolved
        argv,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        stdin=subprocess.DEVNULL,
        shell=False,
        start_new_session=os.name == "posix",
        creationflags=(
            getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) if os.name == "nt" else 0
        ),
    ) as process:
        _register_process(process)
        try:
            output = _collect_process_output(
                process,
                started=started,
                timeout_seconds=timeout_seconds,
                output_limit=output_limit,
            )
        finally:
            _unregister_process(process)
    _LOG.info(
        "process.completed",
        return_code=output.return_code,
        duration_ms=output.duration_ms,
        timed_out=output.timed_out,
        output_limited=output.output_limited,
    )
    return output


def _collect_process_output(
    process: subprocess.Popen[bytes],
    *,
    started: float,
    timeout_seconds: int,
    output_limit: int,
) -> ProcessOutput:
    """Drain a child process under combined runtime and output limits."""
    reader_count = sum(stream is not None for stream in (process.stdout, process.stderr))
    capture = _BoundedCapture(output_limit, reader_count)
    readers = _start_readers(process, capture)
    deadline = started + timeout_seconds
    return_code: int | None = None
    timed_out = False
    output_limited = False
    try:
        return_code, timed_out, output_limited = _run_process_until_deadline(
            process, capture, deadline=deadline
        )
    finally:
        if return_code is None:  # pragma: no cover - defensive BaseException cleanup
            return_code = _terminate(process, tree=True)
        capture.stop()
        for reader in readers:
            reader.join(timeout=_KILL_WAIT_SECONDS)
    return ProcessOutput(
        return_code=return_code,
        stdout=capture.snapshot("stdout"),
        stderr=capture.snapshot("stderr"),
        duration_ms=round((time.monotonic() - started) * 1000),
        timed_out=timed_out,
        output_limited=output_limited,
    )


def _run_process_until_deadline(
    process: subprocess.Popen[bytes], capture: _BoundedCapture, *, deadline: float
) -> tuple[int, bool, bool]:
    """Poll one child until output, natural exit, or timeout/shutdown escalation."""
    shutdown_deadline: float | None = None
    while True:
        now = time.monotonic()
        if shutdown_requested() and shutdown_deadline is None:
            shutdown_deadline = now + _SHUTDOWN_GRACE_SECONDS
        hard_deadline = min(deadline, shutdown_deadline) if shutdown_deadline else deadline
        readers_done, output_limited = capture.wait(min(max(hard_deadline - now, 0), 0.1))
        if output_limited:
            return _terminate(process, tree=True), False, True
        if readers_done:
            return_code = _wait_for_exit(process, hard_deadline)
            if return_code is not None:
                return return_code, False, False
        if time.monotonic() >= hard_deadline:
            return _terminate_at_deadline(process, shutdown_deadline, deadline), True, False


def _wait_for_exit(process: subprocess.Popen[bytes], deadline: float) -> int | None:
    """Wait for a child only until the active bounded deadline."""
    with suppress(subprocess.TimeoutExpired):
        return process.wait(timeout=max(deadline - time.monotonic(), 0))
    return None


def _terminate_at_deadline(
    process: subprocess.Popen[bytes], shutdown_deadline: float | None, deadline: float
) -> int:
    """Escalate a shutdown deadline, retaining hard-kill semantics for normal timeouts."""
    if shutdown_deadline is not None and shutdown_deadline <= deadline:
        return _terminate_process_tree_gracefully(process)
    return _terminate(process, tree=True)
